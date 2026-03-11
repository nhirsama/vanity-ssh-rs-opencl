use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::event::Event;
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_WRITE_ONLY};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, CL_NON_BLOCKING, cl_event, cl_uchar, cl_uint, cl_ulong};
use rand::RngCore;
use rand::rngs::OsRng;
use std::ptr;

const CHACHA20_KERNEL: &str = r#"
inline uint rotl32(const uint x, const uint n) {
    return (x << n) | (x >> (32 - n));
}

inline void quarter_round(__private uint *a, __private uint *b, __private uint *c, __private uint *d) {
    *a += *b; *d ^= *a; *d = rotl32(*d, 16);
    *c += *d; *b ^= *c; *b = rotl32(*b, 12);
    *a += *b; *d ^= *a; *d = rotl32(*d, 8);
    *c += *d; *b ^= *c; *b = rotl32(*b, 7);
}

__kernel void chacha20_seed_batch(
    __global uchar* out,
    __global const uint* key_words,
    __global const uint* nonce_words,
    ulong counter_base
) {
    const size_t gid = get_global_id(0);
    const ulong counter = counter_base + (ulong)gid;

    uint s0 = 0x61707865u;
    uint s1 = 0x3320646eu;
    uint s2 = 0x79622d32u;
    uint s3 = 0x6b206574u;
    uint s4 = key_words[0];
    uint s5 = key_words[1];
    uint s6 = key_words[2];
    uint s7 = key_words[3];
    uint s8 = key_words[4];
    uint s9 = key_words[5];
    uint s10 = key_words[6];
    uint s11 = key_words[7];
    uint s12 = (uint)(counter & 0xfffffffful);
    uint s13 = (uint)(counter >> 32);
    uint s14 = nonce_words[0];
    uint s15 = nonce_words[1];

    uint x0 = s0;
    uint x1 = s1;
    uint x2 = s2;
    uint x3 = s3;
    uint x4 = s4;
    uint x5 = s5;
    uint x6 = s6;
    uint x7 = s7;
    uint x8 = s8;
    uint x9 = s9;
    uint x10 = s10;
    uint x11 = s11;
    uint x12 = s12;
    uint x13 = s13;
    uint x14 = s14;
    uint x15 = s15;

    for (int i = 0; i < 10; i++) {
        quarter_round(&x0, &x4, &x8, &x12);
        quarter_round(&x1, &x5, &x9, &x13);
        quarter_round(&x2, &x6, &x10, &x14);
        quarter_round(&x3, &x7, &x11, &x15);
        quarter_round(&x0, &x5, &x10, &x15);
        quarter_round(&x1, &x6, &x11, &x12);
        quarter_round(&x2, &x7, &x8, &x13);
        quarter_round(&x3, &x4, &x9, &x14);
    }

    x0 += s0;
    x1 += s1;
    x2 += s2;
    x3 += s3;
    x4 += s4;
    x5 += s5;
    x6 += s6;
    x7 += s7;

    const size_t out_offset = gid * 32;

    out[out_offset + 0] = (uchar)(x0 & 0xffu);
    out[out_offset + 1] = (uchar)((x0 >> 8) & 0xffu);
    out[out_offset + 2] = (uchar)((x0 >> 16) & 0xffu);
    out[out_offset + 3] = (uchar)((x0 >> 24) & 0xffu);

    out[out_offset + 4] = (uchar)(x1 & 0xffu);
    out[out_offset + 5] = (uchar)((x1 >> 8) & 0xffu);
    out[out_offset + 6] = (uchar)((x1 >> 16) & 0xffu);
    out[out_offset + 7] = (uchar)((x1 >> 24) & 0xffu);

    out[out_offset + 8] = (uchar)(x2 & 0xffu);
    out[out_offset + 9] = (uchar)((x2 >> 8) & 0xffu);
    out[out_offset + 10] = (uchar)((x2 >> 16) & 0xffu);
    out[out_offset + 11] = (uchar)((x2 >> 24) & 0xffu);

    out[out_offset + 12] = (uchar)(x3 & 0xffu);
    out[out_offset + 13] = (uchar)((x3 >> 8) & 0xffu);
    out[out_offset + 14] = (uchar)((x3 >> 16) & 0xffu);
    out[out_offset + 15] = (uchar)((x3 >> 24) & 0xffu);

    out[out_offset + 16] = (uchar)(x4 & 0xffu);
    out[out_offset + 17] = (uchar)((x4 >> 8) & 0xffu);
    out[out_offset + 18] = (uchar)((x4 >> 16) & 0xffu);
    out[out_offset + 19] = (uchar)((x4 >> 24) & 0xffu);

    out[out_offset + 20] = (uchar)(x5 & 0xffu);
    out[out_offset + 21] = (uchar)((x5 >> 8) & 0xffu);
    out[out_offset + 22] = (uchar)((x5 >> 16) & 0xffu);
    out[out_offset + 23] = (uchar)((x5 >> 24) & 0xffu);

    out[out_offset + 24] = (uchar)(x6 & 0xffu);
    out[out_offset + 25] = (uchar)((x6 >> 8) & 0xffu);
    out[out_offset + 26] = (uchar)((x6 >> 16) & 0xffu);
    out[out_offset + 27] = (uchar)((x6 >> 24) & 0xffu);

    out[out_offset + 28] = (uchar)(x7 & 0xffu);
    out[out_offset + 29] = (uchar)((x7 >> 8) & 0xffu);
    out[out_offset + 30] = (uchar)((x7 >> 16) & 0xffu);
    out[out_offset + 31] = (uchar)((x7 >> 24) & 0xffu);
}
"#;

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

pub struct OpenClSeedGenerator {
    queue: CommandQueue,
    kernel: Kernel,
    seed_buffers: [Buffer<cl_uchar>; 2],
    key_buffer: Buffer<cl_uint>,
    nonce_buffer: Buffer<cl_uint>,
    batch_size: usize,
}

impl OpenClSeedGenerator {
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

        let program = Program::create_and_build_from_source(&context, CHACHA20_KERNEL, "")
            .map_err(|e| format!("failed to build OpenCL kernel: {e}"))?;
        let kernel = Kernel::create(&program, "chacha20_seed_batch")
            .map_err(|e| format!("failed to create kernel: {e}"))?;

        let seed_buffer_a = unsafe {
            Buffer::<cl_uchar>::create(
                &context,
                CL_MEM_WRITE_ONLY,
                batch_size * 32,
                ptr::null_mut(),
            )
            .map_err(|e| format!("failed to create seed buffer A: {e}"))?
        };
        let seed_buffer_b = unsafe {
            Buffer::<cl_uchar>::create(
                &context,
                CL_MEM_WRITE_ONLY,
                batch_size * 32,
                ptr::null_mut(),
            )
            .map_err(|e| format!("failed to create seed buffer B: {e}"))?
        };
        let mut key_buffer = unsafe {
            Buffer::<cl_uint>::create(&context, CL_MEM_READ_ONLY, 8, ptr::null_mut())
                .map_err(|e| format!("failed to create key buffer: {e}"))?
        };
        let mut nonce_buffer = unsafe {
            Buffer::<cl_uint>::create(&context, CL_MEM_READ_ONLY, 2, ptr::null_mut())
                .map_err(|e| format!("failed to create nonce buffer: {e}"))?
        };

        let mut key_words = [0u32; 8];
        for word in &mut key_words {
            *word = OsRng.next_u32();
        }
        let nonce_words = [OsRng.next_u32(), OsRng.next_u32()];

        unsafe {
            queue
                .enqueue_write_buffer(&mut key_buffer, CL_BLOCKING, 0, &key_words, &[])
                .map_err(|e| format!("failed to upload key words: {e}"))?;
            queue
                .enqueue_write_buffer(&mut nonce_buffer, CL_BLOCKING, 0, &nonce_words, &[])
                .map_err(|e| format!("failed to upload nonce words: {e}"))?;
        }

        Ok(Self {
            queue,
            kernel,
            seed_buffers: [seed_buffer_a, seed_buffer_b],
            key_buffer,
            nonce_buffer,
            batch_size,
        })
    }

    pub fn enqueue_seed_batch_read(
        &mut self,
        buffer_index: usize,
        counter_base: u64,
        output: &mut [u8],
        wait_events: &[cl_event],
    ) -> Result<Event, String> {
        if buffer_index > 1 {
            return Err(format!(
                "invalid buffer index {buffer_index}, expected 0 or 1"
            ));
        }
        if output.len() != self.batch_size * 32 {
            return Err(format!(
                "invalid output length {}, expected {}",
                output.len(),
                self.batch_size * 32
            ));
        }

        let counter: cl_ulong = counter_base;
        let seed_buffer = &self.seed_buffers[buffer_index];
        let kernel_event = unsafe {
            ExecuteKernel::new(&self.kernel)
                .set_arg(seed_buffer)
                .set_arg(&self.key_buffer)
                .set_arg(&self.nonce_buffer)
                .set_arg(&counter)
                .set_global_work_size(self.batch_size)
                .enqueue_nd_range(&self.queue)
                .map_err(|e| format!("failed to enqueue kernel: {e}"))?
        };
        let mut read_wait_events: Vec<cl_event> = Vec::with_capacity(wait_events.len() + 1);
        read_wait_events.extend_from_slice(wait_events);
        read_wait_events.push(kernel_event.get());
        unsafe {
            self.queue
                .enqueue_read_buffer(seed_buffer, CL_NON_BLOCKING, 0, output, &read_wait_events)
                .map_err(|e| format!("failed to read seed buffer: {e}"))
        }
    }

    #[allow(dead_code)]
    pub fn generate_seed_batch(
        &mut self,
        counter_base: u64,
        output: &mut [u8],
    ) -> Result<(), String> {
        let event = self.enqueue_seed_batch_read(0, counter_base, output, &[])?;
        event
            .wait()
            .map_err(|e| format!("failed waiting for seed batch: {e}"))?;
        Ok(())
    }
}
