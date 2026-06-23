use std::error::Error;

use client::interactive::run_interactive_loop;
use client::session::Session;
use client::system_dns::detect_system_resolver;
use client::transport::{DnsQueryType, DnsSender};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut domain = "limoo.lol".to_string();
    let mut resolver: Option<String> = None;
    let mut print_system_dns = false;
    let mut interactive = false;
    let mut record_type = DnsQueryType::Txt;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--domain" => {
                domain = args[i + 1].clone();
                i += 2;
            }
            "--resolver" => {
                resolver = Some(args[i + 1].clone());
                i += 2;
            }
            "--print-system-dns" => {
                print_system_dns = true;
                i += 1;
            }
            "--interactive" => {
                interactive = true;
                i += 1;
            }
            "--record_type" | "--record-type" => {
                record_type = match args[i + 1].to_ascii_uppercase().as_str() {
                    "TXT" => DnsQueryType::Txt,
                    "AAAA" => DnsQueryType::Aaaa,
                    other => {
                        eprintln!("error: --record_type must be TXT or AAAA (got {other})");
                        std::process::exit(2);
                    }
                };
                i += 2;
            }
            _ => i += 1,
        }
    }

    if print_system_dns {
        match detect_system_resolver() {
            Ok(Some(r)) => {
                println!("{}", r.address);
                if r.is_loopback {
                    eprintln!("note: loopback address — likely a local DNS stub");
                }
            }
            Ok(None) => {
                eprintln!("no system DNS configured (or platform unsupported)");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    if interactive {
        if let Err(e) = run_interactive_loop(&domain, resolver.as_deref(), record_type).await {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let resolver = resolver.unwrap_or_else(|| "1.1.1.1:53".to_string());
    let sender = DnsSender::new(domain, resolver).with_qtype(record_type);
    match Session::handshake(&sender).await {
        Ok(session) => println!("Handshake succeeded; session_id={}", session.id),
        Err(e) => {
            eprintln!("Handshake failed: {e}");
            std::process::exit(1);
        }
    }
    Ok(())
}
