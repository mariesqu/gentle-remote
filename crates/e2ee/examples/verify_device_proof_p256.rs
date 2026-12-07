//! Check the public values from the Android debug connection-proof line.
use gentle_remote_e2ee::authenticate_device;
use std::process::ExitCode;

const USAGE: &str = "Usage: verify_device_proof_p256 --spki <hex> --transcript <hex> --sig <hex>\n\
                     --transcript is the 32-byte transcript hash.";

fn verify() -> Result<(), String> {
    let mut spki = None;
    let mut transcript = None;
    let mut sig = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let slot = match flag.as_str() {
            "--spki" => &mut spki,
            "--transcript" => &mut transcript,
            "--sig" => &mut sig,
            _ => return Err(USAGE.into()),
        };
        if slot.is_some() {
            return Err(USAGE.into());
        }
        let arg = args.next().ok_or(USAGE)?;
        *slot = Some(hex::decode(arg).map_err(|e| format!("{flag}: {e}"))?);
    }
    let (Some(spki), Some(transcript), Some(sig)) = (spki, transcript, sig) else {
        return Err(USAGE.into());
    };
    let hash = transcript
        .as_slice()
        .try_into()
        .map_err(|_| "--transcript must be a 32-byte hash")?;
    authenticate_device(hash, &spki, &sig).map_err(|e| e.to_string())?;
    Ok(())
}

fn main() -> ExitCode {
    match verify() {
        Ok(()) => {
            println!("VERIFIED");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
