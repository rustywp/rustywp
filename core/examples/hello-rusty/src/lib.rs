//! Hello Rusty — example RustyWP plugin. See ../../docs/plugin-sdk.md.
//! No WASI: plain wasm32-unknown-unknown, JSON in/out via host_call.
use std::alloc::{alloc as sys_alloc, Layout};

#[link(wasm_import_module = "rustywp")]
extern "C" {
    fn host_call(ptr: *const u8, len: usize, out: *mut u8, cap: usize) -> i32;
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 { return std::ptr::null_mut(); }
    unsafe { sys_alloc(Layout::from_size_align(len, 1).unwrap()) }
}

fn call(request: &str) -> String {
    let mut buf = vec![0u8; 8192];
    let n = unsafe { host_call(request.as_ptr(), request.len(), buf.as_mut_ptr(), buf.len()) };
    if n <= 0 { return String::new(); }
    String::from_utf8_lossy(&buf[..n as usize]).to_string()
}

fn log(msg: &str) {
    call(&format!(r#"{{"method":"log","params":{{"message":{}}}}}"#, json_str(msg)));
}

/// Minimal JSON string escaping (enough for this example).
fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[no_mangle]
pub extern "C" fn hook(ptr: *const u8, len: usize, out: *mut u8, cap: usize) -> i32 {
    let input = unsafe { std::slice::from_raw_parts(ptr, len) };
    let input = String::from_utf8_lossy(input);
    let output: String = if input.contains("\"page_render\"") {
        // Bump our own counter (settings permission, namespaced by core).
        let resp = call(r#"{"method":"get_setting","params":{"key":"views"}}"#);
        let views: u64 = resp.split("\"value\":").nth(1)
            .and_then(|v| v.trim_start_matches(['"', ' ']).split('"').next())
            .and_then(|v| v.parse().ok()).unwrap_or(0) + 1;
        call(&format!(r#"{{"method":"set_setting","params":{{"key":"views","value":"{views}"}}}}"#));
        format!("<p><em>🦀 Hello from the Hello Rusty plugin (view #{views}).</em></p>")
    } else if input.contains("\"post_published\"") {
        log("a post was published");
        String::new()
    } else if input.contains("\"comment_submitted\"") {
        log("a comment is waiting for moderation");
        String::new()
    } else {
        String::new()
    };
    if output.is_empty() { return 0; }
    if output.len() > cap { return -(output.len() as i32); }
    unsafe { std::ptr::copy_nonoverlapping(output.as_ptr(), out, output.len()) };
    output.len() as i32
}
