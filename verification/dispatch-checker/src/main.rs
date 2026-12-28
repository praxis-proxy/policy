// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Prints a verdict for each trace file named on the command line.

use std::path::Path;
use std::process::ExitCode;
use std::{env, fs};

use dispatch_checker::{check, trace};

/// Exits with failure only if a file cannot be read. A rejected call is a result.
fn main() -> ExitCode {
    let mut unreadable = false;
    for path in env::args().skip(1) {
        let name = Path::new(&path).file_stem().unwrap_or_default().display();
        match fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|text| trace::read(&text))
        {
            Ok(call) => match check(&call) {
                Ok(()) => println!("{name}: accept"),
                Err(reason) => println!("{name}: reject, {reason:?}"),
            },
            Err(error) => {
                println!("{name}: error, {error}");
                unreadable = true;
            },
        }
    }
    if unreadable {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
