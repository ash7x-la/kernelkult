use std::env;
use std::process::Command;

fn main() {
    let args: Vec<String> = env::args().collect();
    let option = if args.len() > 1 { args[1].as_str() } else { "capture" };

    match option {
        "capture" => capture_screen(),
        _ => println!("[!] Unknown option: {}", option),
    }
}

fn capture_screen() {
    let temp_dir = env::var("TEMP").unwrap_or_else(|_| ".".to_string());
    let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let output_path = format!("{}\\screen_{}.png", temp_dir, timestamp);

    let cmd = format!(
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
        $Screen = [System.Windows.Forms.Screen]::PrimaryScreen; \
        $Width = $Screen.Bounds.Width; \
        $Height = $Screen.Bounds.Height; \
        $Left = $Screen.Bounds.Left; \
        $Top = $Screen.Bounds.Top; \
        $Bitmap = New-Object System.Drawing.Bitmap($Width, $Height); \
        $Graphics = [System.Drawing.Graphics]::FromImage($Bitmap); \
        $Graphics.CopyFromScreen($Left, $Top, 0, 0, $Bitmap.Size); \
        $Bitmap.Save('{}', [System.Drawing.Imaging.ImageFormat]::Png); \
        $Graphics.Dispose(); \
        $Bitmap.Dispose();",
        output_path
    );

    let output = Command::new("powershell.exe")
        .arg("-NoProfile")
        .arg("-Command")
        .arg(&cmd)
        .output();

    match output {
        Ok(out) => {
            if out.status.success() {
                println!("[+] Screenshot saved to: {}", output_path);
            } else {
                println!("[!] PS Error: {}", String::from_utf8_lossy(&out.stderr));
            }
        }
        Err(e) => println!("[!] Failed to run PowerShell: {}", e),
    }
}
