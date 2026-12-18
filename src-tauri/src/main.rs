#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde_json::{json, Value};
use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn has_sidecar(dir: &Path) -> Option<PathBuf> {
    let candidate = dir.join("sidecar");
    if candidate.join("macdfir_sidecar").join("__main__.py").exists() {
        Some(candidate)
    } else {
        None
    }
}

fn ancestors(path: &Path) -> impl Iterator<Item = &Path> {
    path.ancestors()
}

fn find_sidecar_root() -> Result<PathBuf, String> {
    if let Ok(configured) = env::var("MACDFIR_SIDECAR_ROOT") {
        let path = PathBuf::from(configured);
        if path.join("macdfir_sidecar").join("__main__.py").exists() {
            return Ok(path);
        }
        return Err(format!("MACDFIR_SIDECAR_ROOT 无效：{}", path.display()));
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            for resources in [
                parent.join("..").join("Resources"),
                parent.join("..").join("lib").join("MacDFIR"),
            ] {
                if let Some(candidate) = has_sidecar(&resources) {
                    return candidate.canonicalize().map_err(|error| error.to_string());
                }
            }
            roots.push(parent.to_path_buf());
        }
    }

    for root in roots {
        for dir in ancestors(&root) {
            if let Some(candidate) = has_sidecar(dir) {
                return Ok(candidate);
            }
        }
    }
    Err("未找到 sidecar，请设置 MACDFIR_SIDECAR_ROOT".to_string())
}

fn pythonpath_with_sidecar(sidecar_root: &Path) -> String {
    let existing = env::var("PYTHONPATH").unwrap_or_default();
    if existing.is_empty() {
        sidecar_root.display().to_string()
    } else {
        format!("{}:{}", sidecar_root.display(), existing)
    }
}

fn python_in_tree(root: &Path) -> Option<PathBuf> {
    for name in ["python3", "python3.12", "python"] {
        let direct = root.join("bin").join(name);
        if direct.exists() {
            return Some(direct);
        }
    }
    if let Ok(entries) = std::fs::read_dir(root) {
        let mut directories: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|item| item.path()))
            .filter(|path| path.is_dir() && path.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with("cpython-")))
            .collect();
        directories.sort();
        for directory in directories {
            for name in ["python3", "python3.12", "python"] {
                let candidate = directory.join("bin").join(name);
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn find_python_executable() -> PathBuf {
    if let Ok(configured) = env::var("MACDFIR_PYTHON") {
        let path = PathBuf::from(configured);
        if path.exists() {
            return path;
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            for bundled in [
                parent.join("..").join("Resources").join("python"),
                parent.join("..").join("lib").join("MacDFIR").join("python"),
            ] {
                if let Some(python) = python_in_tree(&bundled) {
                    return python;
                }
            }
        }
    }
    if let Ok(home) = env::var("HOME") {
        let managed = PathBuf::from(home).join(".macdfir").join("toolchain").join("python");
        if let Some(python) = python_in_tree(&managed) {
            return python;
        }
    }
    PathBuf::from("python3")
}

fn sidecar_request_blocking(method: String, params: Value) -> Result<Value, String> {
    let sidecar_root = find_sidecar_root()?;
    let request = json!({
        "id": 1,
        "method": method,
        "params": params,
    });
    let python = find_python_executable();
    let mut child = Command::new(python)
        .arg("-m")
        .arg("macdfir_sidecar")
        .env("PYTHONPATH", pythonpath_with_sidecar(&sidecar_root))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("无法启动 Python sidecar：{error}"))?;

    let payload = serde_json::to_string(&request).map_err(|error| error.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .map_err(|error| format!("写入 sidecar 请求失败：{error}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|error| format!("等待 sidecar 失败：{error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout
        .lines()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| {
            let stderr = String::from_utf8_lossy(&output.stderr);
            format!("sidecar 没有返回结果：{}", stderr.trim())
        })?;
    serde_json::from_str(first_line).map_err(|error| format!("sidecar 返回不是 JSON：{error}"))
}

#[tauri::command]
fn open_path(path: String) -> Result<(), String> {
    let target = PathBuf::from(&path);
    if !target.exists() {
        return Err(format!("路径不存在：{path}"));
    }
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut item = Command::new("open");
        item.arg(&target);
        item
    };
    #[cfg(target_os = "linux")]
    let mut command = {
        let mut item = Command::new("xdg-open");
        item.arg(&target);
        item
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut item = Command::new("explorer");
        item.arg(&target);
        item
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    return Err("当前系统不支持打开路径".to_string());
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    command
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("打开路径失败：{error}"))
}

#[tauri::command]
async fn sidecar_request(method: String, params: Value) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || sidecar_request_blocking(method, params))
        .await
        .map_err(|error| format!("sidecar 后台任务失败：{error}"))?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![sidecar_request, open_path])
        .run(tauri::generate_context!())
        .expect("error while running MacDFIR");
}
