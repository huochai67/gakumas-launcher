use std::{env, sync::OnceLock};

use reqwest::{Client, ClientBuilder, NoProxy, Proxy};
use url::Url;

use crate::client::DynError;

static CONFIG_PROXY: OnceLock<Option<ConfigProxy>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigProxy {
    Direct,
    Url(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EnvProxyConfig {
    http: Option<String>,
    https: Option<String>,
    all: Option<String>,
    no_proxy: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SystemProxyConfig {
    proxy_server: String,
    proxy_override: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ParsedWindowsProxy {
    http: Option<String>,
    https: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ResolvedProxyRule {
    url: String,
    no_proxy: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ResolvedProxy {
    http: Option<ResolvedProxyRule>,
    https: Option<ResolvedProxyRule>,
}

/// Configure the proxy from `config.json` (highest priority).
/// Supports proxy URLs (`http://`, `https://`, `socks4/4a/5/5h://`, `socks://`, or `host:port`)
/// as well as `"direct"` / `"none"` to explicitly bypass env and system proxies.
pub fn configure(raw: Option<&str>) -> Result<(), DynError> {
    let parsed = parse_config_proxy(raw)?;
    let _ = CONFIG_PROXY.set(parsed);
    Ok(())
}

/// Create a `reqwest::ClientBuilder` configured with proxy priority:
/// config.json > environment variables > Windows system proxy settings > direct connection.
pub fn client_builder() -> ClientBuilder {
    let resolved = resolve_current_proxy();
    apply_resolved_proxy(Client::builder(), &resolved)
}

fn resolve_current_proxy() -> ResolvedProxy {
    let config = CONFIG_PROXY.get().and_then(Option::as_ref);
    if config.is_some() {
        return resolve_proxy_with_loader(config, &EnvProxyConfig::default(), || None);
    }
    let env = read_env_proxy();
    resolve_proxy_with_loader(None, &env, read_system_proxy)
}

fn parse_config_proxy(raw: Option<&str>) -> Result<Option<ConfigProxy>, DynError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.eq_ignore_ascii_case("direct") || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Some(ConfigProxy::Direct));
    }
    normalize_proxy_url(trimmed, "http")
        .map(|url| Some(ConfigProxy::Url(url)))
        .ok_or_else(|| format!("invalid proxy in config.json: {trimmed}").into())
}

fn read_env_proxy() -> EnvProxyConfig {
    EnvProxyConfig {
        http: first_nonempty_env(&["HTTP_PROXY", "http_proxy"]),
        https: first_nonempty_env(&["HTTPS_PROXY", "https_proxy"]),
        all: first_nonempty_env(&["ALL_PROXY", "all_proxy"]),
        no_proxy: first_nonempty_env(&["NO_PROXY", "no_proxy"]),
    }
}

fn first_nonempty_env(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(value) = env::var(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
fn resolve_proxy(
    config: Option<&ConfigProxy>,
    env: &EnvProxyConfig,
    system: Option<&SystemProxyConfig>,
) -> ResolvedProxy {
    resolve_proxy_with_loader(config, env, || system.cloned())
}

fn resolve_proxy_with_loader(
    config: Option<&ConfigProxy>,
    env: &EnvProxyConfig,
    load_system: impl FnOnce() -> Option<SystemProxyConfig>,
) -> ResolvedProxy {
    if let Some(config) = config {
        return match config {
            ConfigProxy::Direct => ResolvedProxy::default(),
            ConfigProxy::Url(url) => ResolvedProxy {
                http: Some(ResolvedProxyRule {
                    url: url.clone(),
                    no_proxy: None,
                }),
                https: Some(ResolvedProxyRule {
                    url: url.clone(),
                    no_proxy: None,
                }),
            },
        };
    }

    let env_http = env
        .http
        .as_deref()
        .and_then(|v| normalize_proxy_url(v, "http"));
    let env_https = env
        .https
        .as_deref()
        .and_then(|v| normalize_proxy_url(v, "http"));
    let env_all = env
        .all
        .as_deref()
        .and_then(|v| normalize_proxy_url(v, "http"));
    let env_no = env
        .no_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let http_from_env = env_http.or_else(|| env_all.clone());
    let https_from_env = env_https.or(env_all);

    let system = if http_from_env.is_none() || https_from_env.is_none() {
        load_system()
    } else {
        None
    };
    let sys_parsed = system
        .as_ref()
        .map(|s| parse_windows_proxy_server(&s.proxy_server))
        .unwrap_or_default();
    let sys_no = system
        .as_ref()
        .and_then(|s| s.proxy_override.as_deref())
        .and_then(normalize_windows_proxy_override);

    let http = if let Some(url) = http_from_env {
        Some(ResolvedProxyRule {
            url,
            no_proxy: env_no.clone(),
        })
    } else {
        sys_parsed.http.map(|url| ResolvedProxyRule {
            url,
            no_proxy: env_no.clone().or_else(|| sys_no.clone()),
        })
    };

    let https = if let Some(url) = https_from_env {
        Some(ResolvedProxyRule {
            url,
            no_proxy: env_no.clone(),
        })
    } else {
        sys_parsed.https.map(|url| ResolvedProxyRule {
            url,
            no_proxy: env_no.or(sys_no),
        })
    };

    ResolvedProxy { http, https }
}

fn apply_resolved_proxy(builder: ClientBuilder, resolved: &ResolvedProxy) -> ClientBuilder {
    let mut builder = builder.no_proxy();
    if let Some(rule) = &resolved.http {
        if let Ok(proxy) = Proxy::http(&rule.url) {
            let no_proxy = rule.no_proxy.as_deref().and_then(NoProxy::from_string);
            builder = builder.proxy(proxy.no_proxy(no_proxy));
        }
    }
    if let Some(rule) = &resolved.https {
        if let Ok(proxy) = Proxy::https(&rule.url) {
            let no_proxy = rule.no_proxy.as_deref().and_then(NoProxy::from_string);
            builder = builder.proxy(proxy.no_proxy(no_proxy));
        }
    }
    builder
}

fn normalize_proxy_url(raw: &str, default_scheme: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let scheme_lower = scheme.to_ascii_lowercase();
        match scheme_lower.as_str() {
            "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h" => {
                format!("{scheme_lower}://{rest}")
            }
            "socks" => format!("socks5h://{rest}"),
            _ => return None,
        }
    } else {
        format!("{default_scheme}://{trimmed}")
    };

    let parsed = Url::parse(&candidate).ok()?;
    parsed.host_str()?;
    Some(candidate)
}

fn parse_windows_proxy_server(raw: &str) -> ParsedWindowsProxy {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedWindowsProxy::default();
    }

    if !trimmed.contains('=') {
        let url = normalize_proxy_url(trimmed, "http");
        return ParsedWindowsProxy {
            http: url.clone(),
            https: url,
        };
    }

    let mut http = None;
    let mut https = None;
    let mut socks = None;
    let mut fallback = None;

    for entry in trimmed.split(|c: char| c == ';' || c.is_ascii_whitespace()) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((scheme, addr)) = entry.split_once('=') {
            match scheme.trim().to_ascii_lowercase().as_str() {
                "http" if http.is_none() => {
                    http = normalize_proxy_url(addr, "http");
                }
                "https" if https.is_none() => {
                    // On Windows, `https=host:port` specifies an HTTP CONNECT proxy for HTTPS URLs.
                    https = normalize_proxy_url(addr, "http");
                }
                "socks" if socks.is_none() => {
                    socks = normalize_proxy_url(addr, "socks5h");
                }
                s @ ("socks4" | "socks4a" | "socks5" | "socks5h") if socks.is_none() => {
                    socks = normalize_proxy_url(addr, s);
                }
                _ => {}
            }
        } else if fallback.is_none() {
            fallback = normalize_proxy_url(entry, "http");
        }
    }

    ParsedWindowsProxy {
        http: http.or_else(|| fallback.clone()).or_else(|| socks.clone()),
        https: https.or(fallback).or(socks),
    }
}

fn normalize_windows_proxy_override(raw: &str) -> Option<String> {
    let mut entries = Vec::new();
    let mut push_unique = |item: String| {
        if !item.is_empty() && !entries.iter().any(|existing: &String| existing.eq_ignore_ascii_case(&item)) {
            entries.push(item);
        }
    };

    for part in raw.split(';') {
        let mut entry = part.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.eq_ignore_ascii_case("<local>") {
            push_unique("localhost".to_owned());
            push_unique("127.0.0.1".to_owned());
            push_unique("::1".to_owned());
            continue;
        }

        if let Some((scheme, rest)) = entry.split_once("://") {
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
                entry = rest;
            }
        }
        entry = entry.trim_end_matches('/');
        if entry.is_empty() {
            continue;
        }

        // Strip bracketed IPv6 or host:port suffix because NoProxy matches hostnames/IPs without ports.
        if let Some(rest) = entry.strip_prefix('[') {
            if let Some((ipv6, _)) = rest.split_once(']') {
                entry = ipv6;
            }
        } else if entry.matches(':').count() == 1 {
            if let Some((host, port)) = entry.split_once(':') {
                if port.parse::<u16>().is_ok() {
                    entry = host;
                }
            }
        }

        if entry.is_empty() {
            continue;
        }

        if let Some(cidr) = ipv4_wildcard_to_cidr(entry).or_else(|| short_ipv4_cidr(entry)) {
            push_unique(cidr);
        } else if let Some(domain) = entry.strip_prefix("*.") {
            if !domain.is_empty() {
                push_unique(format!(".{domain}"));
            }
        } else {
            push_unique(entry.to_owned());
        }
    }

    (!entries.is_empty()).then(|| entries.join(","))
}

fn ipv4_wildcard_to_cidr(entry: &str) -> Option<String> {
    let parts: Vec<&str> = entry.split('.').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return None;
    }
    let first_star = parts.iter().position(|part| *part == "*")?;
    if first_star == 0 || first_star > 3 || parts[first_star..].iter().any(|part| *part != "*") {
        return None;
    }
    let mut octets = [0u8; 4];
    for (index, part) in parts[..first_star].iter().enumerate() {
        octets[index] = part.parse::<u8>().ok()?;
    }
    Some(format!(
        "{}.{}.{}.{}/{}",
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        first_star * 8
    ))
}

fn short_ipv4_cidr(entry: &str) -> Option<String> {
    let (addr, prefix) = entry.split_once('/')?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let parts: Vec<&str> = addr.split('.').collect();
    if parts.is_empty() || parts.len() >= 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        octets[index] = part.parse::<u8>().ok()?;
    }
    Some(format!(
        "{}.{}.{}.{}/{prefix}",
        octets[0], octets[1], octets[2], octets[3]
    ))
}

#[cfg(windows)]
fn read_system_proxy() -> Option<SystemProxyConfig> {
    windows::read_system_proxy()
}

#[cfg(not(windows))]
fn read_system_proxy() -> Option<SystemProxyConfig> {
    None
}

#[cfg(windows)]
mod windows {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey,
            RegGetValueW, RegOpenKeyExW,
        },
    };

    use super::SystemProxyConfig;

    struct RegKey(HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn open_internet_settings() -> Option<RegKey> {
        let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut key: HKEY = ptr::null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_READ,
                &mut key,
            )
        };
        if status == ERROR_SUCCESS && !key.is_null() {
            Some(RegKey(key))
        } else {
            None
        }
    }

    fn read_dword(key: HKEY, name: &str) -> Option<u32> {
        let value_name = wide(name);
        let mut data: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                key,
                ptr::null(),
                value_name.as_ptr(),
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut data as *mut u32).cast(),
                &mut size,
            )
        };
        (status == ERROR_SUCCESS).then_some(data)
    }

    fn read_string(key: HKEY, name: &str) -> Option<String> {
        let value_name = wide(name);
        let mut size: u32 = 0;
        let status = unsafe {
            RegGetValueW(
                key,
                ptr::null(),
                value_name.as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS || size < 2 {
            return None;
        }
        let len_u16 = (size as usize).div_ceil(2);
        let mut buf = vec![0u16; len_u16];
        let mut actual_size = (buf.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(
                key,
                ptr::null(),
                value_name.as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut actual_size,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let written_u16 = (actual_size as usize) / 2;
        let slice = &buf[..written_u16.min(buf.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let text = String::from_utf16_lossy(&slice[..end]);
        let trimmed = text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    pub(super) fn read_system_proxy() -> Option<SystemProxyConfig> {
        let key = open_internet_settings()?;
        if read_dword(key.0, "ProxyEnable").unwrap_or(0) == 0 {
            return None;
        }
        let proxy_server = read_string(key.0, "ProxyServer")?;
        let proxy_override = read_string(key.0, "ProxyOverride");
        Some(SystemProxyConfig {
            proxy_server,
            proxy_override,
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    #[test]
    fn priority_env_beats_system_and_direct() {
        let system = SystemProxyConfig {
            proxy_server: "127.0.0.1:7890".to_owned(),
            proxy_override: Some("localhost;<local>".to_owned()),
        };

        // 0. config.json proxy overrides both env vars and system proxy
        let cfg_url = parse_config_proxy(Some("http://127.0.0.1:9999")).unwrap();
        let env_full = EnvProxyConfig {
            http: Some("http://127.0.0.1:8080".to_owned()),
            https: Some("http://127.0.0.1:8443".to_owned()),
            all: Some("socks5h://127.0.0.1:1080".to_owned()),
            no_proxy: Some("*".to_owned()),
        };
        let resolved_cfg = resolve_proxy(cfg_url.as_ref(), &env_full, Some(&system));
        assert_eq!(
            resolved_cfg.http,
            Some(ResolvedProxyRule {
                url: "http://127.0.0.1:9999".to_owned(),
                no_proxy: None,
            })
        );
        assert_eq!(
            resolved_cfg.https,
            Some(ResolvedProxyRule {
                url: "http://127.0.0.1:9999".to_owned(),
                no_proxy: None,
            })
        );

        // 0b. config.json "direct" / "none" forces direct over env and system proxy
        let cfg_direct = parse_config_proxy(Some("direct")).unwrap();
        assert_eq!(
            resolve_proxy(cfg_direct.as_ref(), &env_full, Some(&system)),
            ResolvedProxy::default()
        );
        let cfg_none = parse_config_proxy(Some("NONE")).unwrap();
        assert_eq!(
            resolve_proxy(cfg_none.as_ref(), &env_full, Some(&system)),
            ResolvedProxy::default()
        );

        // 1. Specific env vars override system proxy
        let env = EnvProxyConfig {
            http: Some("http://127.0.0.1:8080".to_owned()),
            https: Some("http://127.0.0.1:8443".to_owned()),
            all: None,
            no_proxy: Some("example.com".to_owned()),
        };
        let resolved = resolve_proxy(None, &env, Some(&system));
        assert_eq!(
            resolved.http,
            Some(ResolvedProxyRule {
                url: "http://127.0.0.1:8080".to_owned(),
                no_proxy: Some("example.com".to_owned()),
            })
        );
        assert_eq!(
            resolved.https,
            Some(ResolvedProxyRule {
                url: "http://127.0.0.1:8443".to_owned(),
                no_proxy: Some("example.com".to_owned()),
            })
        );

        // 2. ALL_PROXY env var overrides system proxy for both HTTP and HTTPS
        let env_all = EnvProxyConfig {
            all: Some("socks5h://127.0.0.1:1080".to_owned()),
            ..Default::default()
        };
        let resolved_all = resolve_proxy(None, &env_all, Some(&system));
        assert_eq!(
            resolved_all.http,
            Some(ResolvedProxyRule {
                url: "socks5h://127.0.0.1:1080".to_owned(),
                no_proxy: None,
            })
        );
        assert_eq!(
            resolved_all.https,
            Some(ResolvedProxyRule {
                url: "socks5h://127.0.0.1:1080".to_owned(),
                no_proxy: None,
            })
        );

        // 3. Only HTTPS_PROXY set -> HTTPS uses env, HTTP falls back to system proxy
        let env_https_only = EnvProxyConfig {
            https: Some("127.0.0.1:9000".to_owned()),
            ..Default::default()
        };
        let resolved_mixed = resolve_proxy(None, &env_https_only, Some(&system));
        assert_eq!(
            resolved_mixed.http,
            Some(ResolvedProxyRule {
                url: "http://127.0.0.1:7890".to_owned(),
                no_proxy: Some("localhost,127.0.0.1,::1".to_owned()),
            })
        );
        assert_eq!(
            resolved_mixed.https,
            Some(ResolvedProxyRule {
                url: "http://127.0.0.1:9000".to_owned(),
                no_proxy: None,
            })
        );

        // 4. No env vars -> system proxy used
        let resolved_sys = resolve_proxy(None, &EnvProxyConfig::default(), Some(&system));
        assert_eq!(
            resolved_sys.http,
            Some(ResolvedProxyRule {
                url: "http://127.0.0.1:7890".to_owned(),
                no_proxy: Some("localhost,127.0.0.1,::1".to_owned()),
            })
        );
        assert_eq!(
            resolved_sys.https,
            Some(ResolvedProxyRule {
                url: "http://127.0.0.1:7890".to_owned(),
                no_proxy: Some("localhost,127.0.0.1,::1".to_owned()),
            })
        );

        // 5. NO_PROXY env var overrides system ProxyOverride
        let env_no_proxy = EnvProxyConfig {
            no_proxy: Some("*".to_owned()),
            ..Default::default()
        };
        let resolved_no = resolve_proxy(None, &env_no_proxy, Some(&system));
        assert_eq!(
            resolved_no.https.as_ref().and_then(|r| r.no_proxy.as_deref()),
            Some("*")
        );

        // 6. Neither config, env, nor system -> direct
        let resolved_direct = resolve_proxy(None, &EnvProxyConfig::default(), None);
        assert_eq!(resolved_direct, ResolvedProxy::default());
    }

    #[test]
    fn parse_windows_proxy_server_formats() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:7890"),
            ParsedWindowsProxy {
                http: Some("http://127.0.0.1:7890".to_owned()),
                https: Some("http://127.0.0.1:7890".to_owned()),
            }
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891"),
            ParsedWindowsProxy {
                http: Some("http://127.0.0.1:7890".to_owned()),
                https: Some("http://127.0.0.1:7891".to_owned()),
            }
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:7890 https=https://proxy.local:8443"),
            ParsedWindowsProxy {
                http: Some("http://127.0.0.1:7890".to_owned()),
                https: Some("https://proxy.local:8443".to_owned()),
            }
        );
        assert_eq!(
            parse_windows_proxy_server("socks=127.0.0.1:7891"),
            ParsedWindowsProxy {
                http: Some("socks5h://127.0.0.1:7891".to_owned()),
                https: Some("socks5h://127.0.0.1:7891".to_owned()),
            }
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:7890;socks=127.0.0.1:7891"),
            ParsedWindowsProxy {
                http: Some("http://127.0.0.1:7890".to_owned()),
                https: Some("socks5h://127.0.0.1:7891".to_owned()),
            }
        );
        assert_eq!(
            parse_windows_proxy_server("socks://127.0.0.1:1080"),
            ParsedWindowsProxy {
                http: Some("socks5h://127.0.0.1:1080".to_owned()),
                https: Some("socks5h://127.0.0.1:1080".to_owned()),
            }
        );
        assert_eq!(
            parse_windows_proxy_server("[::1]:7890"),
            ParsedWindowsProxy {
                http: Some("http://[::1]:7890".to_owned()),
                https: Some("http://[::1]:7890".to_owned()),
            }
        );
        assert_eq!(
            parse_windows_proxy_server("ftp=127.0.0.1:21"),
            ParsedWindowsProxy::default()
        );
    }

    #[test]
    fn normalize_windows_override_entries() {
        let normalized = normalize_windows_proxy_override(
            "localhost;127.*;10.*;192.168.*;169.254/16;*.example.com;http://foo.bar:8080;[::1]:9000;<local>",
        );
        assert_eq!(
            normalized.as_deref(),
            Some("localhost,127.0.0.0/8,10.0.0.0/8,192.168.0.0/16,169.254.0.0/16,.example.com,foo.bar,::1,127.0.0.1")
        );
        assert_eq!(
            normalize_windows_proxy_override("<local>").as_deref(),
            Some("localhost,127.0.0.1,::1")
        );
        assert_eq!(normalize_windows_proxy_override(" ; "), None);
    }

    async fn spawn_http_responder(body: &'static str) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn client_routes_through_proxy_bypasses_override_and_connects_direct() {
        // 1. Proxied request hits proxy server instead of unreachable origin
        let (proxy_addr, proxy_task) = spawn_http_responder("via-proxy").await;
        let system = SystemProxyConfig {
            proxy_server: format!("{proxy_addr}"),
            proxy_override: None,
        };
        let resolved = resolve_proxy(None, &EnvProxyConfig::default(), Some(&system));
        let client = apply_resolved_proxy(Client::builder(), &resolved)
            .build()
            .unwrap();
        let text = client
            .get("http://example.invalid/test")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(text, "via-proxy");
        proxy_task.await.unwrap();

        // 2. Request matching Windows ProxyOverride (127.*) bypasses proxy and hits origin directly
        let (origin_addr, origin_task) = spawn_http_responder("direct-origin").await;
        let system_with_override = SystemProxyConfig {
            proxy_server: "127.0.0.1:1".to_owned(),
            proxy_override: Some("127.*;<local>".to_owned()),
        };
        let resolved_bypass =
            resolve_proxy(None, &EnvProxyConfig::default(), Some(&system_with_override));
        let client_bypass = apply_resolved_proxy(Client::builder(), &resolved_bypass)
            .build()
            .unwrap();
        let text = client_bypass
            .get(format!("http://{origin_addr}/direct"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(text, "direct-origin");
        origin_task.await.unwrap();

        // 3. Direct mode (no env, no system proxy) hits origin directly
        let (origin_addr2, origin_task2) = spawn_http_responder("direct-mode").await;
        let resolved_direct = resolve_proxy(None, &EnvProxyConfig::default(), None);
        let client_direct = apply_resolved_proxy(Client::builder(), &resolved_direct)
            .build()
            .unwrap();
        let text = client_direct
            .get(format!("http://{origin_addr2}/direct"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(text, "direct-mode");
        origin_task2.await.unwrap();
    }

    #[test]
    fn env_all_skips_system_proxy_lookup() {
        let env = EnvProxyConfig {
            all: Some("http://127.0.0.1:8080".to_owned()),
            ..Default::default()
        };
        let mut called = false;
        let resolved = resolve_proxy_with_loader(None, &env, || {
            called = true;
            Some(SystemProxyConfig {
                proxy_server: "127.0.0.1:7890".to_owned(),
                proxy_override: None,
            })
        });
        assert!(!called);
        assert_eq!(
            resolved.http.as_ref().map(|r| r.url.as_str()),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            resolved.https.as_ref().map(|r| r.url.as_str()),
            Some("http://127.0.0.1:8080")
        );
    }

    #[test]
    fn config_proxy_skips_system_lookup_and_validates() {
        let cfg = parse_config_proxy(Some("127.0.0.1:7890")).unwrap();
        let mut called = false;
        let resolved = resolve_proxy_with_loader(cfg.as_ref(), &EnvProxyConfig::default(), || {
            called = true;
            None
        });
        assert!(!called);
        assert_eq!(
            resolved.http.as_ref().map(|r| r.url.as_str()),
            Some("http://127.0.0.1:7890")
        );
        assert_eq!(
            resolved.https.as_ref().map(|r| r.url.as_str()),
            Some("http://127.0.0.1:7890")
        );

        assert_eq!(parse_config_proxy(None).unwrap(), None);
        assert_eq!(parse_config_proxy(Some("   ")).unwrap(), None);
        assert_eq!(
            parse_config_proxy(Some("socks://127.0.0.1:1080")).unwrap(),
            Some(ConfigProxy::Url("socks5h://127.0.0.1:1080".to_owned()))
        );
        assert_eq!(
            parse_config_proxy(Some("direct")).unwrap(),
            Some(ConfigProxy::Direct)
        );
        assert!(parse_config_proxy(Some("ftp://127.0.0.1:21")).is_err());
        assert!(parse_config_proxy(Some("http://")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_registry_read_is_safe() {
        // Exercises real HKCU Internet Settings FFI without mutating host state.
        let _ = read_system_proxy();
    }
}
