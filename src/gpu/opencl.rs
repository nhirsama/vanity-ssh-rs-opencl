use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_WRITE_ONLY};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_uchar};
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
    private_keys: Buffer<cl_uchar>,
    public_keys: Buffer<cl_uchar>,
    key_root: Buffer<cl_uchar>,
    batch_size: usize,
}

impl OpenClEd25519Generator {
    pub fn new(batch_size: usize) -> Result<Self, String> {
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

        let private_keys = unsafe {
            Buffer::<cl_uchar>::create(
                &context,
                CL_MEM_WRITE_ONLY,
                batch_size * 32,
                ptr::null_mut(),
            )
            .map_err(|e| format!("failed to create private key buffer: {e}"))?
        };
        let public_keys = unsafe {
            Buffer::<cl_uchar>::create(
                &context,
                CL_MEM_WRITE_ONLY,
                batch_size * 32,
                ptr::null_mut(),
            )
            .map_err(|e| format!("failed to create public key buffer: {e}"))?
        };
        let key_root = unsafe {
            Buffer::<cl_uchar>::create(&context, CL_MEM_READ_ONLY, 32, ptr::null_mut())
                .map_err(|e| format!("failed to create key root buffer: {e}"))?
        };

        Ok(Self {
            queue,
            kernel,
            private_keys,
            public_keys,
            key_root,
            batch_size,
        })
    }

    pub fn generate_batch(
        &mut self,
        private_out: &mut [u8],
        public_out: &mut [u8],
    ) -> Result<(), String> {
        if private_out.len() != self.batch_size * 32 || public_out.len() != self.batch_size * 32 {
            return Err(format!(
                "invalid output length, expected {} bytes per output",
                self.batch_size * 32
            ));
        }

        let mut key_root = [0u8; 32];
        OsRng.fill_bytes(&mut key_root);

        unsafe {
            self.queue
                .enqueue_write_buffer(&mut self.key_root, CL_BLOCKING, 0, &key_root, &[])
                .map_err(|e| format!("failed to upload key root: {e}"))?;
        }

        let kernel_event = unsafe {
            ExecuteKernel::new(&self.kernel)
                .set_arg(&self.private_keys)
                .set_arg(&self.public_keys)
                .set_arg(&self.key_root)
                .set_global_work_size(self.batch_size)
                .enqueue_nd_range(&self.queue)
                .map_err(|e| format!("failed to enqueue kernel: {e}"))?
        };

        let wait_events = [kernel_event.get()];
        unsafe {
            self.queue
                .enqueue_read_buffer(
                    &self.private_keys,
                    CL_BLOCKING,
                    0,
                    private_out,
                    &wait_events,
                )
                .map_err(|e| format!("failed to read private keys: {e}"))?;
            self.queue
                .enqueue_read_buffer(&self.public_keys, CL_BLOCKING, 0, public_out, &wait_events)
                .map_err(|e| format!("failed to read public keys: {e}"))?;
        }

        Ok(())
    }
}
