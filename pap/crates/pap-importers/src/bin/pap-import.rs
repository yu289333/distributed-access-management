//! `pap-import` — small CLI to import a provider policy into the neutral IR.
//!
//! Usage:
//!   pap-import aws   <file.json | -> [--name NAME]
//!   pap-import azure <file.json | -> [--name NAME]
//!
//! Prints the neutral IR as pretty JSON on stdout.

use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use pap_importers::{aws_iam, azure_rbac, ImportError};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("pap-import: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((provider, rest)) = args.split_first() else {
        return Err(usage());
    };
    let Some(path) = rest.first() else {
        return Err(usage());
    };

    let mut name = None;
    let mut index = 1;
    while index < rest.len() {
        match rest[index].as_str() {
            "--name" => {
                let Some(value) = rest.get(index + 1) else {
                    return Err("--name requires a value".to_string());
                };
                name = Some(value.clone());
                index += 2;
            }
            other => return Err(format!("unknown argument `{other}`\n{}", usage())),
        }
    }

    let source = read_source(path)?;
    let policy = match provider.as_str() {
        "aws" => aws_iam::parse_policy_with(
            &source,
            aws_iam::AwsImportOptions {
                name,
                ..aws_iam::AwsImportOptions::default()
            },
        ),
        "azure" => azure_rbac::parse_policy_with(&source, azure_rbac::AzureImportOptions { name }),
        other => {
            return Err(format!(
                "unsupported provider `{other}` (supported: aws, azure)\n{}",
                usage()
            ))
        }
    }
    .map_err(import_error)?;

    let output = serde_json::to_string_pretty(&policy)
        .map_err(|error| format!("failed to serialize IR: {error}"))?;
    println!("{output}");
    Ok(())
}

fn read_source(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut buffer = String::new();
        io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|error| format!("failed to read stdin: {error}"))?;
        Ok(buffer)
    } else {
        fs::read_to_string(path).map_err(|error| format!("failed to read {path}: {error}"))
    }
}

fn import_error(error: ImportError) -> String {
    error.to_string()
}

fn usage() -> String {
    "usage: pap-import <aws|azure> <file.json | -> [--name NAME]".to_string()
}
