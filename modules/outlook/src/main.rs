use std::env;
use std::process::Command;

fn main() {
    let args: Vec<String> = env::args().collect();
    let option = if args.len() > 1 { args[1].as_str() } else { "all" };

    match option {
        "contacts" => export_contacts(),
        "emails" => export_emails(),
        "all" => {
            export_contacts();
            export_emails();
        }
        _ => println!("[!] Unknown option: {}", option),
    }
}

fn export_contacts() {
    println!("\n--- [ Outlook Contacts ] ---");
    let cmd = "$outlook = New-Object -ComObject Outlook.Application; $namespace = $outlook.GetNamespace('MAPI'); $contacts = $namespace.GetDefaultFolder(10).Items; $contacts | Select-Object FullName, Email1Address, MobileTelephoneNumber | Format-Table -AutoSize";
    run_ps(cmd);
}

fn export_emails() {
    println!("\n--- [ Outlook Emails (Recent) ] ---");
    let cmd = "$outlook = New-Object -ComObject Outlook.Application; $namespace = $outlook.GetNamespace('MAPI'); $inbox = $namespace.GetDefaultFolder(6).Items; $inbox | Sort-Object ReceivedTime -Descending | Select-Object -First 10 Subject, SenderName, ReceivedTime | Format-Table -AutoSize";
    run_ps(cmd);
}

fn run_ps(cmd: &str) {
    let output = Command::new("powershell.exe")
        .arg("-NoProfile")
        .arg("-Command")
        .arg(cmd)
        .output();

    match output {
        Ok(out) => {
            println!("{}", String::from_utf8_lossy(&out.stdout));
            if !out.status.success() {
                println!("[!] PS Error: {}", String::from_utf8_lossy(&out.stderr));
            }
        }
        Err(e) => println!("[!] Failed to run PowerShell: {}", e),
    }
}
