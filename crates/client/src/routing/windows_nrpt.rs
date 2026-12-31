//! Windows NRPT (Name Resolution Policy Table) 规则的原生读写实现。
//!
//! 本地 NRPT 规则没有公开的 Win32 API，PowerShell 的 `Add-DnsClientNrptRule`
//! 等 cmdlet 也是直接写入注册表。这里直接维护
//! `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
//! 下的规则子键，避免在客户端运行时拉起 PowerShell。

use anyhow::{bail, Context, Result};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_MULTI_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};

const NRPT_BASE: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const NRPT_VERSION: u32 = 1;
const NRPT_OVERRIDE_DNS: u32 = 0x8;

#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

#[derive(Debug, Clone)]
pub(crate) struct NrptRule {
    pub key_name: String,
    pub comment: String,
    pub namespaces: Vec<String>,
    pub name_servers: Vec<String>,
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_bytes(value: &str) -> Vec<u8> {
    wide(value)
        .into_iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn multi_sz_bytes(values: &[String]) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    for value in values {
        units.extend(value.encode_utf16());
        units.push(0);
    }
    if units.is_empty() {
        units.push(0);
    }
    units.push(0);
    units
        .into_iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn query_value(hkey: HKEY, name: &str) -> Result<Option<(u32, Vec<u8>)>> {
    let name_wide = wide(name);
    let mut value_type: u32 = 0;
    let mut size: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            name_wide.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        bail!("读取注册表值 {name} 失败 (错误码: {status})");
    }
    let mut data = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            name_wide.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        bail!("读取注册表值 {name} 失败 (错误码: {status})");
    }
    data.truncate(size as usize);
    Ok(Some((value_type, data)))
}

fn utf16_units(data: &[u8]) -> Vec<u16> {
    data.chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect()
}

fn decode_sz(data: &[u8]) -> String {
    let units = utf16_units(data);
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn decode_multi_sz(data: &[u8]) -> Vec<String> {
    let units = utf16_units(data);
    let mut values = Vec::new();
    let mut start = 0usize;
    for (index, &unit) in units.iter().enumerate() {
        if unit != 0 {
            continue;
        }
        if index == start {
            break;
        }
        values.push(String::from_utf16_lossy(&units[start..index]));
        start = index + 1;
    }
    values
}

fn decode_servers(value_type: u32, data: &[u8]) -> Vec<String> {
    match value_type {
        REG_MULTI_SZ => decode_multi_sz(data),
        _ => decode_sz(data)
            .split(';')
            .map(str::trim)
            .filter(|server| !server.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
    }
}

fn open_base_key(access: u32) -> Result<Option<HKEY>> {
    let path = wide(NRPT_BASE);
    let mut hkey: HKEY = std::ptr::null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, access, &mut hkey) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        bail!("打开 NRPT 注册表键失败 (错误码: {status})");
    }
    Ok(Some(hkey))
}

pub(crate) fn list_rules() -> Result<Vec<NrptRule>> {
    let Some(base) = open_base_key(KEY_READ)? else {
        return Ok(Vec::new());
    };
    let mut rules = Vec::new();
    let mut index = 0u32;
    loop {
        let mut name_buf = vec![0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                base,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != ERROR_SUCCESS {
            unsafe {
                RegCloseKey(base);
            }
            bail!("枚举 NRPT 规则失败 (错误码: {status})");
        }
        index += 1;
        let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let subkey_path = wide(&format!("{NRPT_BASE}\\{key_name}"));
        let mut subkey: HKEY = std::ptr::null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_path.as_ptr(),
                0,
                KEY_READ,
                &mut subkey,
            )
        };
        if status != ERROR_SUCCESS {
            continue;
        }
        let rule = (|| -> Result<NrptRule> {
            let comment = query_value(subkey, "Comment")?
                .map(|(_, data)| decode_sz(&data))
                .unwrap_or_default();
            let namespaces = query_value(subkey, "Name")?
                .map(|(_, data)| decode_multi_sz(&data))
                .unwrap_or_default();
            let name_servers = query_value(subkey, "GenericDNSServers")?
                .map(|(value_type, data)| decode_servers(value_type, &data))
                .unwrap_or_default();
            Ok(NrptRule {
                key_name: key_name.clone(),
                comment,
                namespaces,
                name_servers,
            })
        })();
        unsafe {
            RegCloseKey(subkey);
        }
        rules.push(rule.with_context(|| format!("读取 NRPT 规则 {key_name} 失败"))?);
    }
    unsafe {
        RegCloseKey(base);
    }
    Ok(rules)
}

fn new_rule_key() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed) as u128;
    let pid = std::process::id() as u128;
    let mut state = nanos ^ (pid << 64) ^ (seq << 32) ^ (&COUNTER as *const _ as u128);
    let mut bytes = [0u8; 16];
    for byte in &mut bytes {
        state = state
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(0xBF58_476D_1CE4_E5B9);
        *byte = (state >> 64) as u8;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{{{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub(crate) fn add_rule(comment: &str, namespaces: &[String], servers: &[IpAddr]) -> Result<String> {
    if namespaces.is_empty() {
        bail!("NRPT 规则至少需要一个域名空间");
    }
    if servers.is_empty() {
        bail!("NRPT 规则至少需要一个 DNS 服务器");
    }
    let key_name = new_rule_key();
    let path = wide(&format!("{NRPT_BASE}\\{key_name}"));
    let mut hkey: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        bail!("创建 NRPT 规则注册表键失败 (错误码: {status})");
    }

    let set_value = |name: &str, value_type: u32, data: &[u8]| -> Result<()> {
        let name_wide = wide(name);
        let status = unsafe {
            RegSetValueExW(
                hkey,
                name_wide.as_ptr(),
                0,
                value_type,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            bail!("写入 NRPT 值 {name} 失败 (错误码: {status})");
        }
        Ok(())
    };

    let result = (|| -> Result<()> {
        set_value("Version", REG_DWORD, &NRPT_VERSION.to_le_bytes())?;
        set_value("Name", REG_MULTI_SZ, &multi_sz_bytes(namespaces))?;
        let joined = servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(";");
        set_value("GenericDNSServers", REG_SZ, &wide_bytes(&joined))?;
        set_value("ConfigOptions", REG_DWORD, &NRPT_OVERRIDE_DNS.to_le_bytes())?;
        set_value("Comment", REG_SZ, &wide_bytes(comment))?;
        set_value("DisplayName", REG_SZ, &wide_bytes(comment))?;
        Ok(())
    })();

    unsafe {
        RegCloseKey(hkey);
    }
    if let Err(error) = result {
        let _ = remove_rule(&key_name);
        return Err(error);
    }
    flush_dns_cache();
    Ok(key_name)
}

pub(crate) fn remove_rule(key_name: &str) -> Result<()> {
    let path = wide(&format!("{NRPT_BASE}\\{key_name}"));
    let status = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, path.as_ptr()) };
    if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    bail!("删除 NRPT 规则 {key_name} 失败 (错误码: {status})");
}

pub(crate) fn remove_rules_by_comment_prefix(prefix: &str) -> Result<()> {
    let mut removed = false;
    for rule in list_rules()? {
        if rule.comment.starts_with(prefix) {
            remove_rule(&rule.key_name)?;
            removed = true;
        }
    }
    if removed {
        flush_dns_cache();
    }
    Ok(())
}

pub(crate) fn remove_rules_by_comment(comment: &str) -> Result<()> {
    let mut removed = false;
    for rule in list_rules()? {
        if rule.comment == comment {
            remove_rule(&rule.key_name)?;
            removed = true;
        }
    }
    if removed {
        flush_dns_cache();
    }
    Ok(())
}

pub(crate) fn flush_dns_cache() {
    unsafe {
        DnsFlushResolverCache();
    }
}
