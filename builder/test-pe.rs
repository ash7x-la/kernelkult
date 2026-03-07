use std::fs;
fn main() {
    let pe = fs::read("dist/core_agent.exe").unwrap();
    let e_lfanew = u32::from_le_bytes(pe[0x3C..0x40].try_into().unwrap()) as usize;
    let opt = e_lfanew + 24;
    let tls_rva = u32::from_le_bytes(pe[opt+168..opt+172].try_into().unwrap());
    let tls_size = u32::from_le_bytes(pe[opt+172..opt+176].try_into().unwrap());
    println!("TLS RVA: {:#x}, Size: {:#x}", tls_rva, tls_size);
}
