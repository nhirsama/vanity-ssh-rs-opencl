use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_WRITE_ONLY};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_uchar, cl_uint, cl_ulong};
use rand::RngCore;
use rand::rngs::OsRng;
use std::ptr;

const KERNEL_NAME: &str = "generate_ed25519_key";
const ED25519_KERNEL_SOURCE: &str = concat!(
    include_str!("kernels/types.cl"),
    include_str!("kernels/sha512.cl"),
    include_str!("kernels/sha_bindings.cl"),
    include_str!("kernels/curve25519-constants.cl"),
    include_str!("kernels/curve25519-constants2.cl"),
    include_str!("kernels/curve25519.cl"),
    include_str!("kernels/entry.cl")
);

#[derive(Debug, Clone)]
pub struct OpenClDeviceInfo {
    pub name: String,
    pub vendor: String,
    pub version: String,
}

pub fn list_gpu_devices() -> Result<Vec<OpenClDeviceInfo>, String> {
    let ids = get_all_devices(CL_DEVICE_TYPE_GPU)
        .map_err(|e| format!("failed to query OpenCL GPU devices: {e}"))?;
    let mut devices = Vec::with_capacity(ids.len());

    for id in ids {
        let dev = Device::new(id);
        let name = dev
            .name()
            .map_err(|e| format!("failed to read OpenCL device name: {e}"))?;
        let vendor = dev
            .vendor()
            .map_err(|e| format!("failed to read OpenCL device vendor: {e}"))?;
        let version = dev
            .version()
            .map_err(|e| format!("failed to read OpenCL device version: {e}"))?;
        devices.push(OpenClDeviceInfo {
            name,
            vendor,
            version,
        });
    }

    Ok(devices)
}

pub struct OpenClEd25519Generator {
    queue: CommandQueue,
    kernel: Kernel,
    match_private_key: Buffer<cl_uchar>,
    match_public_key: Buffer<cl_uchar>,
    hit_index: Buffer<cl_uint>,
    key_root: Buffer<cl_uchar>,
    suffix: Buffer<cl_uchar>,
    suffix_len: cl_uint,
    keys_per_thread: cl_uint,
    counter_base: cl_ulong,
    global_work_size: usize,
    local_work_size: Option<usize>,
    batch_size: usize,
}

pub type OpenClMatch = ([u8; 32], [u8; 32]);

impl OpenClEd25519Generator {
    pub fn new(
        batch_size: usize,
        suffix_bytes: &[u8],
        keys_per_thread: u32,
        local_work_size: Option<usize>,
    ) -> Result<Self, String> {
        if keys_per_thread == 0 {
            return Err("keys_per_thread must be > 0".to_string());
        }
        let global_work_size = batch_size / keys_per_thread as usize;
        if global_work_size == 0 || global_work_size * keys_per_thread as usize != batch_size {
            return Err("batch size must be divisible by keys_per_thread".to_string());
        }
        if let Some(lws) = local_work_size {
            if lws == 0 || global_work_size % lws != 0 {
                return Err("local_work_size must divide global_work_size".to_string());
            }
        }
        let device_id = *get_all_devices(CL_DEVICE_TYPE_GPU)
            .map_err(|e| format!("failed to query OpenCL GPU devices: {e}"))?
            .first()
            .ok_or_else(|| "no OpenCL GPU devices found".to_string())?;
        let device = Device::new(device_id);
        let context =
            Context::from_device(&device).map_err(|e| format!("failed to create context: {e}"))?;
        let queue = CommandQueue::create_default(&context, 0)
            .map_err(|e| format!("failed to create command queue: {e}"))?;

        let program = Program::create_and_build_from_source(&context, ED25519_KERNEL_SOURCE, "")
            .map_err(|e| format!("failed to build OpenCL kernel: {e}"))?;
        let kernel = Kernel::create(&program, KERNEL_NAME)
            .map_err(|e| format!("failed to create kernel: {e}"))?;

        let match_private_key = unsafe {
            Buffer::<cl_uchar>::create(&context, CL_MEM_WRITE_ONLY, 32, ptr::null_mut())
                .map_err(|e| format!("failed to create private key buffer: {e}"))?
        };
        let match_public_key = unsafe {
            Buffer::<cl_uchar>::create(&context, CL_MEM_WRITE_ONLY, 32, ptr::null_mut())
                .map_err(|e| format!("failed to create public key buffer: {e}"))?
        };
        let mut hit_index = unsafe {
            Buffer::<cl_uint>::create(&context, CL_MEM_WRITE_ONLY, 1, ptr::null_mut())
                .map_err(|e| format!("failed to create hit index buffer: {e}"))?
        };
        let key_root = unsafe {
            Buffer::<cl_uchar>::create(&context, CL_MEM_READ_ONLY, 32, ptr::null_mut())
                .map_err(|e| format!("failed to create key root buffer: {e}"))?
        };
        let mut suffix_buf = vec![0u8; 6];
        suffix_buf[..suffix_bytes.len()].copy_from_slice(suffix_bytes);
        let mut suffix = unsafe {
            Buffer::<cl_uchar>::create(&context, CL_MEM_READ_ONLY, 6, ptr::null_mut())
                .map_err(|e| format!("failed to create suffix buffer: {e}"))?
        };

        let initial_hit = [u32::MAX];
        unsafe {
            queue
                .enqueue_write_buffer(&mut hit_index, CL_BLOCKING, 0, &initial_hit, &[])
                .map_err(|e| format!("failed to initialize hit index: {e}"))?;
            queue
                .enqueue_write_buffer(&mut suffix, CL_BLOCKING, 0, &suffix_buf, &[])
                .map_err(|e| format!("failed to upload suffix bytes: {e}"))?;
        }

        Ok(Self {
            queue,
            kernel,
            match_private_key,
            match_public_key,
            hit_index,
            key_root,
            suffix,
            suffix_len: suffix_bytes.len() as cl_uint,
            keys_per_thread,
            counter_base: 0,
            global_work_size,
            local_work_size,
            batch_size,
        })
    }

    pub fn find_match_in_next_batch(&mut self) -> Result<Option<OpenClMatch>, String> {
        let mut private_out = [0u8; 32];
        let mut public_out = [0u8; 32];
        let mut hit_out = [u32::MAX];

        let mut key_root = [0u8; 32];
        OsRng.fill_bytes(&mut key_root);
        let reset_hit = [u32::MAX];

        unsafe {
            self.queue
                .enqueue_write_buffer(&mut self.key_root, CL_BLOCKING, 0, &key_root, &[])
                .map_err(|e| format!("failed to upload key root: {e}"))?;
            self.queue
                .enqueue_write_buffer(&mut self.hit_index, CL_BLOCKING, 0, &reset_hit, &[])
                .map_err(|e| format!("failed to reset hit index: {e}"))?;
        }

        let mut exec = ExecuteKernel::new(&self.kernel);
        unsafe {
            exec.set_arg(&self.match_private_key)
                .set_arg(&self.match_public_key)
                .set_arg(&self.hit_index)
                .set_arg(&self.key_root)
                .set_arg(&self.suffix)
                .set_arg(&self.suffix_len)
                .set_arg(&self.counter_base)
                .set_arg(&self.keys_per_thread);
        }
        exec.set_global_work_size(self.global_work_size);
        if let Some(lws) = self.local_work_size {
            exec.set_local_work_size(lws);
        }
        let kernel_event = unsafe {
            exec.enqueue_nd_range(&self.queue)
                .map_err(|e| format!("failed to enqueue kernel: {e}"))?
        };
        self.counter_base = self.counter_base.wrapping_add(self.batch_size as cl_ulong);

        let wait_events = [kernel_event.get()];
        unsafe {
            self.queue
                .enqueue_read_buffer(&self.hit_index, CL_BLOCKING, 0, &mut hit_out, &wait_events)
                .map_err(|e| format!("failed to read hit index: {e}"))?;
        }

        if hit_out[0] == u32::MAX {
            return Ok(None);
        }

        unsafe {
            self.queue
                .enqueue_read_buffer(
                    &self.match_private_key,
                    CL_BLOCKING,
                    0,
                    &mut private_out,
                    &wait_events,
                )
                .map_err(|e| format!("failed to read matched private key: {e}"))?;
            self.queue
                .enqueue_read_buffer(
                    &self.match_public_key,
                    CL_BLOCKING,
                    0,
                    &mut public_out,
                    &wait_events,
                )
                .map_err(|e| format!("failed to read matched public key: {e}"))?;
        }

        Ok(Some((private_out, public_out)))
    }
}
