fn main() {
    let code = opensplit::cli::run_from_args(std::env::args_os());
    if code != 0 {
        std::process::exit(code);
    }
}
