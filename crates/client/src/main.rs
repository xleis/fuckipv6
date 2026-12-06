use anyhow::Result;

fn should_launch_desktop_shell(argument_count: usize, has_desktop: bool) -> bool {
    argument_count == 1 && has_desktop
}

fn main() -> Result<()> {
    if let Some(exit_code) = fuckipv6_client::runtime_process::internal_entrypoint() {
        std::process::exit(exit_code);
    }

    // An unadorned invocation is the client entry point. Select the native
    // desktop presentation when available; otherwise the normal entrypoint
    // starts the WebUI. Operational arguments remain node control interfaces.
    #[cfg(all(
        feature = "desktop-shell",
        any(
            target_os = "windows",
            target_os = "macos",
            all(target_os = "linux", target_env = "gnu")
        )
    ))]
    if should_launch_desktop_shell(
        std::env::args_os().len(),
        fuckipv6_client::ui::DisplayEnvironment::detect().has_desktop(),
    ) {
        fuckipv6_desktop_shell::run();
        return Ok(());
    }

    fuckipv6_client::cli::run_entrypoint()
}

#[cfg(test)]
mod tests {
    use super::should_launch_desktop_shell;

    #[test]
    fn only_unadorned_desktop_invocation_opens_native_shell() {
        assert!(should_launch_desktop_shell(1, true));
        assert!(!should_launch_desktop_shell(1, false));
        assert!(!should_launch_desktop_shell(2, true));
        assert!(!should_launch_desktop_shell(2, false));
    }
}
