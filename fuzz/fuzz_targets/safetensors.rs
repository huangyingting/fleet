//! safetensors files (wafi-guard's `safetensors::Tensors::parse`, which
//! reads the guard model's weights). No panic; every tensor's bytes are
//! as many as its shape and type say, and together they are the file's
//! data, exactly.
#![no_main]

use libfuzzer_sys::fuzz_target;

fn size(dtype: &str) -> usize {
    match dtype {
        "BOOL" | "U8" | "I8" | "F8_E4M3" | "F8_E5M2" => 1,
        "U16" | "I16" | "F16" | "BF16" => 2,
        "U32" | "I32" | "F32" => 4,
        "U64" | "I64" | "F64" => 8,
        other => panic!("type {other} taken"),
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(tensors) = wafi_guard::safetensors::Tensors::parse(data) else {
        return;
    };
    let header = u64::from_le_bytes(data[..8].try_into().unwrap()) as usize;
    let mut total = 0;
    for name in tensors.names() {
        let t = tensors.tensor(name).unwrap();
        let elements: usize = t.shape.iter().product();
        assert_eq!(t.data.len(), elements * size(t.dtype), "{name}");
        total += t.data.len();
    }
    assert_eq!(total, data.len() - 8 - header);
});
