use gnark_plonky2_verifier_ffi::*;

#[test]
fn reject_malformed_phase2_state() {
    for raw in [&[][..], &[0; 320], &[255; 4096]] {
        assert!(validate_phase2(raw).is_err());
        assert!(contribute_phase2(raw).is_err());
        assert!(verify_phase2(raw, raw).is_err());
    }
}

#[cfg(feature = "phase2-test")]
#[test]
fn verify_phase2_chain_in_memory() {
    assert!(create_test_phase2(4).is_err());
    for index in 0..4 {
        let initial = create_test_phase2(index).unwrap();
        validate_initial_phase2(&initial).unwrap();
        validate_phase2(&initial).unwrap();
        let first = contribute_phase2(&initial).unwrap();
        validate_phase2(&first).unwrap();
        assert!(validate_initial_phase2(&first).is_err());
        verify_phase2(&initial, &first).unwrap();
        let mut second = contribute_phase2(&first).unwrap();
        verify_phase2(&first, &second).unwrap();
        assert!(verify_phase2(&initial, &second).is_err());
        assert!(verify_phase2(&first, &first).is_err());
        assert!(verify_phase2(&first, &initial).is_err());
        *second.last_mut().unwrap() ^= 1;
        assert!(verify_phase2(&first, &second).is_err());
        assert!(verify_phase2(&initial, &first[..first.len() - 1]).is_err());
        let mut oversized = initial;
        oversized[50..54].fill(255);
        assert!(validate_phase2(&oversized).is_err());
    }
}

#[cfg(feature = "phase2-test")]
#[test]
fn file_and_bytes_interoperate() {
    let initial = create_test_phase2(0).unwrap();
    let first = contribute_phase2(&initial).unwrap();
    let dir = std::env::temp_dir().join(format!("phase2-{}-{:?}", std::process::id(), std::thread::current().id()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("response_0001.bin");
    let output = dir.join("response_0002.bin");
    std::fs::write(&input, &first).unwrap();
    contribute_groth16_phase2(input.to_str().unwrap(), output.to_str().unwrap()).unwrap();
    let second = std::fs::read(output).unwrap();
    verify_phase2(&first, &second).unwrap();
    let third = contribute_phase2(&second).unwrap();
    verify_phase2(&second, &third).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(all(feature = "phase2-wasm", feature = "phase2-test"))]
#[test]
#[ignore = "requires Node.js with Web Crypto"]
fn wasm_response_verifies_natively() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let initial = create_test_phase2(0).unwrap();
    let first = contribute_phase2(&initial).unwrap();
    let mut child = Command::new("node")
        .current_dir(env!("OUT_DIR"))
        .args(["-e", r#"
            const fs = require('node:fs')
            require('./wasm_exec.js')
            const go = new Go()
            const moduleBytes = fs.readFileSync('contribute.wasm')
            const instance = new WebAssembly.Instance(new WebAssembly.Module(moduleBytes), go.importObject)
            go.run(instance)
            if (globalThis.contribute(new Uint8Array()) !== null) process.exit(1)
            const response = globalThis.contribute(new Uint8Array(fs.readFileSync(0)))
            if (!(response instanceof Uint8Array)) process.exit(2)
            fs.writeFileSync(1, response)
        "#])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(&first).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    verify_phase2(&first, &output.stdout).unwrap();
}
