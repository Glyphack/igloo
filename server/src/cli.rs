use hickory_proto::rr::Name;

use crate::Config;
use std::error::Error;

pub(crate) enum Cli {
    Run(Config),
    Keygen,
}

impl Cli {
    pub fn parse(args: &[String]) -> Result<Cli, Box<dyn Error>> {
        let mut port: u16 = 53;
        let mut zone_str: Option<String> = None;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--port" => {
                    port = args.get(i + 1).ok_or("--port requires a value")?.parse()?;
                    i += 2;
                }
                "--zone" => {
                    zone_str = Some(args.get(i + 1).ok_or("--zone requires a value")?.clone());
                    i += 2;
                }
                "--keygen" => return Ok(Cli::Keygen),
                other => return Err(format!("unknown argument: {other}").into()),
            }
        }
        let zone_str = zone_str.ok_or("--zone <domain> is required (e.g. --zone example.com)")?;
        let zone_ascii = if zone_str.ends_with('.') {
            zone_str
        } else {
            format!("{zone_str}.")
        };
        let zone = Name::from_ascii(&zone_ascii)?;
        if zone.num_labels() == 0 {
            return Err("--zone must contain at least one label".into());
        }
        Ok(Cli::Run(Config { port, zone }))
    }
}
