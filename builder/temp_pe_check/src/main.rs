use goblin::pe::PE;
fn main() {
    let bytes = std::fs::read("../dist/core_agent.exe").unwrap();
    let pe = PE::parse(&bytes).unwrap();
    if let Some(tls) = pe.tls_data {
        println!("TLS Data found:");
        println!("  Address of Callbacks: {:#x}", tls.image_tls_directory.address_of_callbacks);
    } else {
        println!("No TLS Data found.");
    }
}
