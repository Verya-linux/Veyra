//! `veyra-runtime-build` — build a Runtime bundle (.vrt) from a directory
//! containing `runtime.json` and `modules/<module>/...`.

use std::path::PathBuf;

use clap::Parser;

use veyra_core::error::Result;
use veyra_runtime::RuntimeBundle;

#[derive(Parser)]
#[command(name = "veyra-runtime-build", version, about = "Build a Veyra Runtime bundle")]
struct Cli {
    /// Directory containing runtime.json and modules/.
    #[arg(default_value = ".")]
    dir: PathBuf,
    /// Output bundle path.
    #[arg(long)]
    output: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error [{}]: {err}", err.class());
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let bundle = RuntimeBundle::from_dir(&cli.dir)?;
    let out = cli.output.unwrap_or_else(|| {
        PathBuf::from(format!(
            "{}-{}.vrt",
            bundle.descriptor.runtime, bundle.descriptor.version
        ))
    });
    bundle.write_to_file(&out)?;
    println!(
        "built {} (runtime {} {})",
        out.display(),
        bundle.descriptor.runtime,
        bundle.descriptor.version
    );
    Ok(())
}
