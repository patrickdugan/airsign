//! Process hardening for the offline signer (Linux): no core dumps, not
//! ptrace-able by same-user processes, and memory locked so secrets never reach
//! swap (the live image has no swap either; this covers other setups).

#[cfg(target_os = "linux")]
pub fn harden() -> Vec<String> {
    let mut notes = Vec::new();
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        // MCL_FUTURE under a finite RLIMIT_MEMLOCK turns later allocations into
        // aborts, so lock only when the limit allows it.
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim);
        if lim.rlim_cur == libc::RLIM_INFINITY || libc::geteuid() == 0 {
            if libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0 {
                notes.push("could not lock memory (mlockall failed)".into());
            }
        } else {
            notes.push("memory not locked: RLIMIT_MEMLOCK is finite (the live image sets it to infinity)".into());
        }
    }
    notes
}

#[cfg(not(target_os = "linux"))]
pub fn harden() -> Vec<String> {
    vec!["not running on Linux: no memory locking or core-dump suppression".into()]
}

/// Read a secret without echo. Keep the input buffer zeroizing, and always
/// restore terminal echo after an I/O failure or an unwinding panic.
#[cfg(target_os = "linux")]
pub fn read_line_noecho() -> std::io::Result<zeroize::Zeroizing<String>> {
    use std::io::{self, BufRead};

    struct RestoreEcho(Option<libc::termios>);
    impl Drop for RestoreEcho {
        fn drop(&mut self) {
            if let Some(saved) = &self.0 {
                unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, saved); }
            }
        }
    }

    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    let mut restore = RestoreEcho(None);
    if is_tty {
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut hidden = saved;
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        restore.0 = Some(saved);
    }
    let mut secret = zeroize::Zeroizing::new(String::new());
    let result = io::stdin().lock().read_line(&mut secret);
    drop(restore);
    if is_tty {
        println!();
    }
    result?;
    Ok(secret)
}

#[cfg(not(target_os = "linux"))]
pub fn read_line_noecho() -> std::io::Result<zeroize::Zeroizing<String>> {
    use std::io::BufRead;
    let mut secret = zeroize::Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut secret)?;
    Ok(secret)
}

/// Validate a camera device path before passing it to `zbarcam`.
pub fn validate_camera_device(device: &str) -> Result<&str, String> {
    if device.is_empty() || device.starts_with('-') || device.contains('\0') {
        return Err("invalid camera device path".into());
    }
    Ok(device)
}

/// Run the QR scanner with Ctrl-C delivered to it but not to us, so cancelling a
/// scan returns to the prompt instead of ending the session.
#[cfg(target_os = "linux")]
pub fn scan_qr_with_zbarcam(device: &str) -> Result<zeroize::Zeroizing<String>, String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use zeroize::{Zeroize, Zeroizing};
    let device = validate_camera_device(device)?;
    let mut cmd = Command::new("zbarcam");
    cmd.args(["--raw", "--nodisplay", "--oneshot", "-Sdisable", "-Sqrcode.enable", "--", device])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
    let out = cmd.output();
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
    }
    match out {
        Ok(mut o) if o.status.success() => {
            let mut text = match String::from_utf8(std::mem::take(&mut o.stdout)) {
                Ok(s) => Zeroizing::new(s),
                Err(e) => {
                    let mut bytes = e.into_bytes();
                    let s = Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
                    bytes.zeroize();
                    s
                }
            };
            o.stdout.zeroize();
            let end = text.trim_end().len();
            text.truncate(end);
            let leading = text.len() - text.trim_start().len();
            if leading > 0 {
                text.drain(..leading);
            }
            Ok(text)
        }
        Ok(mut o) => {
            o.stdout.zeroize();
            Err("scan cancelled or camera not available".into())
        }
        Err(e) => Err(format!("cannot run zbarcam ({e}); is a camera scanner installed?")),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn scan_qr_with_zbarcam(device: &str) -> Result<zeroize::Zeroizing<String>, String> {
    validate_camera_device(device)?;
    Err("camera scanning is only supported on Linux".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camera_device_rejects_option_injection_and_nul() {
        assert!(validate_camera_device("/dev/video0").is_ok());
        assert!(validate_camera_device("").is_err());
        assert!(validate_camera_device("--xml").is_err());
        assert!(validate_camera_device("-Sdisable").is_err());
        assert!(validate_camera_device("/dev/video0\0bad").is_err());
    }
}
