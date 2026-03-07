use std::env;
use std::process::Command;

fn main() {
    let args: Vec<String> = env::args().collect();
    let option = if args.len() > 1 { args[1].as_str() } else { "all" };

    match option {
        "applocker" => check_applocker(),
        "asr" => check_asr(),
        "wsc" => check_wsc(),
        "all" => {
            check_applocker();
            check_asr();
            check_wsc();
        }
        _ => println!("[!] Unknown option: {}", option),
    }
}

fn check_applocker() {
    println!("\n--- [ AppLocker Policy ] ---");
    let script = "if (Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue) { \
                    $p = Get-AppLockerPolicy -Effective; \
                    if ($p.PolicyEntries) { $p.PolicyEntries | Format-Table } else { 'No AppLocker policies defined.' } \
                  } else { 'AppLocker PowerShell module not found on this system.' }";
    run_ps(script);
}

fn check_asr() {
    println!("\n--- [ ASR Rules ] ---");
    let script = "$pref = Get-MpPreference; \
                  if ($pref.AttackSurfaceReductionRules_Ids) { \
                    for ($i=0; $i -lt $pref.AttackSurfaceReductionRules_Ids.Count; $i++) { \
                        Write-Host (\"ID: \" + $pref.AttackSurfaceReductionRules_Ids[$i] + \" | Action: \" + $pref.AttackSurfaceReductionRules_Actions[$i]) \
                    } \
                  } else { 'No ASR rules found.' }";
    run_ps(script);
}

fn check_wsc() {
    println!("\n--- [ Windows Security Center ] ---");
    let cmd = "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName, productState; Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | Select-Object displayName, productState";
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
