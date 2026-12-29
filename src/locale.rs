//! Đổi locale hệ thống sang zh-CN theo yêu cầu người dùng (modal).
//! Nâng quyền qua PowerShell RunAs, Set-WinSystemLocale + Set-Culture
//! + Set-WinHomeLocation (như doi-locale-vn-trung.ps1), rồi hẹn khởi
//! động lại sau 30 giây (hủy được bằng `shutdown /a`).

#[cfg(target_os = "windows")]
use std::process::Command;

/// Khởi chạy tiến trình nâng quyền đổi locale + hẹn restart.
/// Trả Err với mô tả nếu không khởi chạy được; người dùng bấm
/// "No" ở hộp UAC thì tiến trình con không chạy (không báo về được).
pub fn change_to_zh_cn_and_restart() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let inner = "Set-WinSystemLocale zh-CN; Set-Culture zh-CN; \
                     Set-WinHomeLocation -GeoId 45; \
                     shutdown.exe /r /t 30 /c \"MCGS Recovery Tool: khoi dong lai de ap dung locale zh-CN\"";
        let script = format!(
            "Start-Process powershell.exe -Verb RunAs -ArgumentList \
             '-NoProfile','-ExecutionPolicy','Bypass','-Command','{}'",
            inner.replace('\'', "''")
        );
        let mut cmd = Command::new("powershell");
        crate::no_window(&mut cmd)
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
            .spawn()
            .map_err(|e| format!("không khởi chạy được PowerShell nâng quyền: {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("đổi locale chỉ áp dụng trên Windows".into())
    }
}
