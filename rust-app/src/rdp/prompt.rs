//! 系统凭据窗口的等待状态。由调用方传入单调时钟，离线测试无需启动远程桌面。

use super::{win, HWND};
use std::time::Duration;

const CRED_CLASS: &str = "Credential Dialog Xaml Host";
const STABLE: Duration = Duration::from_millis(400);
pub(super) const POLL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Prompt {
    pub hwnd: HWND,
    pub broker_pid: u32,
    pub owner_pid: Option<u32>,
}

impl Prompt {
    pub fn existing() -> Option<Vec<HWND>> {
        win::windows_of_class(CRED_CLASS, false)
    }

    pub fn is_showing() -> bool {
        let hwnd = win::foreground();
        hwnd != 0 && win::class_of(hwnd) == CRED_CLASS
    }

    /// 仅接受唯一可见的系统凭据框。取完宿主和归属后再检查前台，避免跨窗口取样。
    pub fn foreground() -> Option<Self> {
        let hwnd = win::foreground();
        if hwnd == 0 || win::class_of(hwnd) != CRED_CLASS {
            return None;
        }
        let broker_pid = win::credential_broker_pid(hwnd)?;
        let owner_pid = win::root_owner_pid(hwnd);
        if win::windows_of_class(CRED_CLASS, true)? != [hwnd] || win::foreground() != hwnd {
            return None;
        }
        Some(Self {
            hwnd,
            broker_pid,
            owner_pid,
        })
    }
}

pub(super) struct PromptWait {
    mstsc_pid: u32,
    existing: Vec<HWND>,
    last_dialog: Duration,
    last_sample: Duration,
    candidate: Option<(Prompt, Duration)>,
}

impl PromptWait {
    pub fn new(mstsc_pid: u32, existing: Vec<HWND>) -> Self {
        Self {
            mstsc_pid,
            existing,
            last_dialog: Duration::ZERO,
            last_sample: Duration::ZERO,
            candidate: None,
        }
    }

    pub fn observe(
        &mut self,
        now: Duration,
        dialog: bool,
        foreground: Option<Prompt>,
    ) -> Option<Prompt> {
        if dialog {
            self.last_dialog = now;
        }
        // 休眠、阻塞或调度停顿期间的时间不能算前台稳定时间。
        if now - self.last_sample > POLL * 2 + Duration::from_millis(50) {
            self.candidate = None;
        }
        self.last_sample = now;
        let Some(current) = foreground.filter(|p| {
            !dialog && !self.existing.contains(&p.hwnd) && p.owner_pid == Some(self.mstsc_pid)
        }) else {
            self.candidate = None;
            return None;
        };
        let since = match self.candidate {
            Some((previous, since)) if previous == current => since,
            _ => {
                self.candidate = Some((current, now));
                return None;
            }
        };
        (now - since >= STABLE).then_some(current)
    }

    /// 旧等待时间仅用于给出手动输入提示，绝不能代替归属校验。
    pub fn manual_due(&self, now: Duration, clicked_connect: bool) -> bool {
        self.candidate.is_none()
            && now - self.last_dialog >= Duration::from_secs(6)
            && (clicked_connect || now >= Duration::from_secs(9))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn prompt() -> Prompt {
        Prompt {
            hwnd: 12,
            broker_pid: 20,
            owner_pid: Some(31),
        }
    }

    #[test]
    fn confirmed_prompt_becomes_ready_within_half_a_second_without_a_warning() {
        let mut wait = PromptWait::new(31, vec![]);
        for ms in [100, 200, 300, 400, 499] {
            assert_eq!(
                wait.observe(Duration::from_millis(ms), false, Some(prompt())),
                None
            );
        }
        assert_eq!(
            wait.observe(Duration::from_millis(500), false, Some(prompt())),
            Some(prompt())
        );
    }

    #[test]
    fn losing_focus_replacing_a_window_or_showing_a_dialog_restarts_the_wait() {
        for (dialog, changed) in [
            (false, None),
            (
                false,
                Some(Prompt {
                    hwnd: 15,
                    ..prompt()
                }),
            ),
            (
                false,
                Some(Prompt {
                    broker_pid: 21,
                    ..prompt()
                }),
            ),
            (true, Some(prompt())),
        ] {
            let mut wait = PromptWait::new(31, vec![]);
            let mut poll = |ms, d, fg| wait.observe(Duration::from_millis(ms), d, fg);
            assert_eq!(poll(0, false, Some(prompt())), None);
            assert_eq!(poll(200, false, Some(prompt())), None);
            assert_eq!(poll(350, dialog, changed), None);
            assert_eq!(poll(400, false, Some(prompt())), None);
            assert_eq!(poll(600, false, Some(prompt())), None);
            assert_eq!(poll(799, false, Some(prompt())), None);
            assert_eq!(poll(800, false, Some(prompt())), Some(prompt()));
        }
    }

    #[test]
    fn unrelated_or_preexisting_prompts_never_pass_even_after_long_wait() {
        for (pid, existing) in [(32, vec![]), (31, vec![12])] {
            let mut wait = PromptWait::new(pid, existing);
            for ms in (0..60000).step_by(100) {
                assert_eq!(
                    wait.observe(Duration::from_millis(ms), false, Some(prompt())),
                    None
                );
            }
        }
    }

    #[test]
    fn no_owner_cannot_authorize_input_by_timeout_or_by_dropping_a_foreign_owner() {
        let mut wait = PromptWait::new(31, vec![]);
        let other = Prompt {
            owner_pid: Some(32),
            ..prompt()
        };
        let unowned = Prompt {
            owner_pid: None,
            ..prompt()
        };
        assert_eq!(wait.observe(Duration::ZERO, false, Some(other)), None);
        for ms in (100..60000).step_by(100) {
            let time = Duration::from_millis(ms);
            assert_eq!(wait.observe(time, false, Some(unowned)), None);
            assert_eq!(wait.manual_due(time, true), ms >= 6000);
            assert_eq!(wait.manual_due(time, false), ms >= 9000);
        }
    }

    #[test]
    fn a_paused_process_needs_fresh_samples_after_resume() {
        let mut wait = PromptWait::new(31, vec![]);
        assert_eq!(wait.observe(Duration::ZERO, false, Some(prompt())), None);
        assert_eq!(
            wait.observe(Duration::from_secs(12), false, Some(prompt())),
            None
        );
    }

    #[test]
    fn a_slow_connection_still_gets_the_full_stability_period() {
        let mut wait = PromptWait::new(31, vec![]);
        for ms in [20_000, 20_100, 20_200, 20_300] {
            let time = Duration::from_millis(ms);
            assert_eq!(wait.observe(time, false, Some(prompt())), None);
            assert!(!wait.manual_due(time, false));
        }
        assert_eq!(
            wait.observe(Duration::from_millis(20_400), false, Some(prompt())),
            Some(prompt())
        );
    }
}
