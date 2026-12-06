//! Catchable-signal cancellation and exact terminal restoration for pair only.
use anyhow::{bail, Result};
use std::{
    io::{IsTerminal, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::sync::watch;
pub(super) struct Cancellation {
    pub stop: Arc<AtomicBool>,
    pub receiver: watch::Receiver<bool>,
    task: tokio::task::JoinHandle<()>,
}
impl Cancellation {
    pub fn new() -> Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        // Register before any hidden prompt can become visible to its caller.
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        let mut quit = signal(SignalKind::quit())?;
        let mut stop_signal = signal(SignalKind::from_raw(libc::SIGTSTP))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (sender, receiver) = watch::channel(false);
        let task = tokio::spawn(async move {
            tokio::select! {_=interrupt.recv()=>{},_=terminate.recv()=>{},_=hangup.recv()=>{},_=quit.recv()=>{},_=stop_signal.recv()=>{}}
            flag.store(true, Ordering::Release);
            let _ = sender.send(true);
        });
        Ok(Self {
            stop,
            receiver,
            task,
        })
    }
    pub async fn prompt(&self, prompt: &'static str, hidden: bool, max: usize) -> Result<String> {
        let stop = self.stop.clone();
        tokio::task::spawn_blocking(move || read_line(prompt, hidden, max, &stop))
            .await
            .map_err(|_| anyhow::anyhow!("terminal input unavailable"))?
    }
    pub async fn prompt_owned(&self, prompt: String, hidden: bool, max: usize) -> Result<String> {
        let stop = self.stop.clone();
        tokio::task::spawn_blocking(move || read_line(&prompt, hidden, max, &stop))
            .await
            .map_err(|_| anyhow::anyhow!("terminal input unavailable"))?
    }
}
impl Drop for Cancellation {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub(super) async fn cancelled(mut receiver: watch::Receiver<bool>) {
    let _ = receiver.wait_for(|cancelled| *cancelled).await;
}
struct Restore(libc::termios);
impl Drop for Restore {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.0) };
    }
}
fn read_line(prompt: &str, hidden: bool, max: usize, stop: &AtomicBool) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!("pairing requires an interactive terminal");
    }
    let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(libc::STDIN_FILENO, original.as_mut_ptr()) } != 0 {
        bail!("terminal input unavailable");
    }
    let original = unsafe { original.assume_init() };
    let _restore = Restore(original);
    let mut attributes = original;
    if hidden {
        attributes.c_lflag &= !(libc::ECHO | libc::ECHONL);
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &attributes) } != 0 {
            bail!("cannot hide terminal input");
        }
    }
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut data = Vec::new();
    loop {
        if stop.load(Ordering::Acquire) {
            bail!("pairing cancelled");
        }
        let mut fd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut fd, 1, 100) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            bail!("terminal input unavailable");
        }
        if ready == 0 {
            continue;
        }
        let mut byte = 0u8;
        let count = unsafe { libc::read(libc::STDIN_FILENO, (&mut byte as *mut u8).cast(), 1) };
        if count < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if count != 1 {
            bail!("terminal input closed");
        }
        if byte == b'\n' {
            break;
        }
        if data.len() >= max {
            bail!("terminal input too long");
        }
        data.push(byte);
    }
    if hidden {
        println!();
    }
    if data.last() == Some(&b'\r') {
        data.pop();
    }
    String::from_utf8(data).map_err(|_| anyhow::anyhow!("terminal input must be UTF-8"))
}
