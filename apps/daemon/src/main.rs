#![forbid(unsafe_code)]

mod platform_select;

use std::process::ExitCode;

use agentchat_brand::Brand;

fn main() -> ExitCode {
    let _ = platform_select::select_daemon_platform(&Brand::CURRENT);
    ExitCode::SUCCESS
}
