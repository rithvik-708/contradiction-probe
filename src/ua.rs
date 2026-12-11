//! Claimed-OS classification from User-Agent / platform strings. Pure.

use crate::types::BrowserReport;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ClaimedOs {
    Windows,
    Android,
    #[serde(rename = "iOS")]
    Ios,
    #[serde(rename = "macOS")]
    MacOs,
    #[serde(rename = "ChromeOS")]
    ChromeOs,
    Linux,
    /// BlackBerry OS 7 (RIM's own stack), PlayBook / BB10 (QNX). Not Linux; Android-based
    /// BlackBerry phones (KEYone, Priv, ...) report "Android" and classify as Android.
    BlackBerry,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsSource {
    UaData,
    UserAgent,
    Platform,
    None,
}

impl OsSource {
    pub fn label(self) -> &'static str {
        match self {
            OsSource::UaData => "from UA-CH",
            OsSource::UserAgent => "from UA",
            OsSource::Platform => "from navigator.platform",
            OsSource::None => "no OS claim",
        }
    }
}

impl ClaimedOs {
    pub fn name(self) -> &'static str {
        match self {
            ClaimedOs::Windows => "Windows",
            ClaimedOs::Android => "Android",
            ClaimedOs::Ios => "iOS",
            ClaimedOs::MacOs => "macOS",
            ClaimedOs::ChromeOs => "ChromeOS",
            ClaimedOs::Linux => "Linux",
            ClaimedOs::BlackBerry => "BlackBerry (QNX/BB OS)",
            ClaimedOs::Unknown => "Unknown",
        }
    }

    /// Initial IP TTL the OS's TCP stack uses.
    pub fn expected_initial_ttl(self) -> Option<u8> {
        match self {
            ClaimedOs::Windows => Some(128),
            ClaimedOs::Linux
            | ClaimedOs::Android
            | ClaimedOs::MacOs
            | ClaimedOs::Ios
            | ClaimedOs::ChromeOs => Some(64),
            // No reliable published default for QNX / BB OS 7 browsers: don't guess.
            ClaimedOs::BlackBerry | ClaimedOs::Unknown => None,
        }
    }

    pub fn is_mobile(self) -> bool {
        matches!(
            self,
            ClaimedOs::Android | ClaimedOs::Ios | ClaimedOs::BlackBerry
        )
    }

    /// Coarse OS family for cross-signal comparisons: Linux, Android and ChromeOS share
    /// a kernel and `navigator.platform` style ("Linux ..."), macOS and iOS share Apple.
    pub fn family(self) -> Option<&'static str> {
        match self {
            ClaimedOs::Windows => Some("Windows"),
            ClaimedOs::MacOs | ClaimedOs::Ios => Some("Apple"),
            ClaimedOs::Linux | ClaimedOs::Android | ClaimedOs::ChromeOs => Some("Linux"),
            ClaimedOs::BlackBerry => Some("BlackBerry"),
            ClaimedOs::Unknown => None,
        }
    }
}

/// Classify a User-Agent string alone.
pub fn classify_ua(ua: &str) -> ClaimedOs {
    if ua.contains("Windows NT") || ua.contains("Windows Phone") {
        ClaimedOs::Windows
    } else if ua.contains("Android") {
        // must precede Linux: Android UAs contain "Linux"
        ClaimedOs::Android
    } else if ua.contains("BlackBerry")
        || ua.contains("BB10")
        || ua.contains("PlayBook")
        || ua.contains("RIM Tablet")
    {
        ClaimedOs::BlackBerry
    } else if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod") {
        ClaimedOs::Ios
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        ClaimedOs::MacOs
    } else if ua.contains("CrOS") {
        ClaimedOs::ChromeOs
    } else if ua.contains("Linux") || ua.contains("X11") {
        ClaimedOs::Linux
    } else {
        ClaimedOs::Unknown
    }
}

/// Classify `navigator.platform`.
pub fn classify_platform(p: &str) -> ClaimedOs {
    let l = p.to_ascii_lowercase();
    if l.starts_with("win") {
        ClaimedOs::Windows
    } else if l.contains("android") {
        ClaimedOs::Android
    } else if l.contains("iphone") || l.contains("ipad") || l.contains("ipod") {
        ClaimedOs::Ios
    } else if l.starts_with("mac") {
        ClaimedOs::MacOs
    } else if l.contains("cros") {
        ClaimedOs::ChromeOs
    } else if l.contains("blackberry") || l.contains("bb10") || l.contains("qnx") {
        ClaimedOs::BlackBerry
    } else if l.contains("linux") || l.contains("x11") {
        ClaimedOs::Linux
    } else {
        ClaimedOs::Unknown
    }
}

/// Classify the UA-CH `platform` value (`"Windows"`, `"macOS"`, `"Android"`, ...).
pub fn classify_uadata_platform(p: &str) -> ClaimedOs {
    match p.trim().to_ascii_lowercase().as_str() {
        "windows" => ClaimedOs::Windows,
        "android" => ClaimedOs::Android,
        "ios" => ClaimedOs::Ios,
        "macos" => ClaimedOs::MacOs,
        "chrome os" | "chromeos" => ClaimedOs::ChromeOs,
        "linux" => ClaimedOs::Linux,
        _ => ClaimedOs::Unknown,
    }
}

/// Combine the signals. Preference: uaData.platform → userAgent → navigator.platform.
/// iPadOS 13+ masquerades as Macintosh; touch points > 1 reveal it.
pub fn claimed_os(r: &BrowserReport) -> (ClaimedOs, OsSource) {
    let mut out = (ClaimedOs::Unknown, OsSource::None);
    if let Some(p) = r.ua_data.as_ref().and_then(|u| u.platform.as_deref()) {
        let os = classify_uadata_platform(p);
        if os != ClaimedOs::Unknown {
            out = (os, OsSource::UaData);
        }
    }
    if out.0 == ClaimedOs::Unknown {
        if let Some(ua) = r.user_agent.as_deref() {
            let os = classify_ua(ua);
            if os != ClaimedOs::Unknown {
                out = (os, OsSource::UserAgent);
            }
        }
    }
    if out.0 == ClaimedOs::Unknown {
        if let Some(p) = r.platform.as_deref() {
            let os = classify_platform(p);
            if os != ClaimedOs::Unknown {
                out = (os, OsSource::Platform);
            }
        }
    }
    if out.0 == ClaimedOs::MacOs && r.max_touch_points.unwrap_or(0) > 1 {
        out.0 = ClaimedOs::Ios;
    }
    out
}

/// True if the UA looks like a desktop browser (has an engine token, is not mobile).
pub fn is_desktop_browser(r: &BrowserReport, os: ClaimedOs) -> bool {
    let ua = r.user_agent.as_deref().unwrap_or("");
    let browserish = ua.contains("Mozilla/5.0")
        && (ua.contains("Gecko") || ua.contains("AppleWebKit") || ua.contains("Chrome"));
    let mobile = os.is_mobile()
        || ua.contains("Mobile")
        || r.ua_data.as_ref().and_then(|u| u.mobile).unwrap_or(false);
    browserish && !mobile && os != ClaimedOs::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::UaData;

    const CHROME_WIN: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const SAFARI_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
    const CHROME_ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";
    const FF_LINUX: &str =
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
    const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
    const CROS: &str = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    #[test]
    fn ua_classification() {
        assert_eq!(classify_ua(CHROME_WIN), ClaimedOs::Windows);
        assert_eq!(classify_ua(SAFARI_MAC), ClaimedOs::MacOs);
        assert_eq!(classify_ua(CHROME_ANDROID), ClaimedOs::Android);
        assert_eq!(classify_ua(FF_LINUX), ClaimedOs::Linux);
        assert_eq!(classify_ua(IPHONE), ClaimedOs::Ios);
        assert_eq!(classify_ua(CROS), ClaimedOs::ChromeOs);
        assert_eq!(classify_ua("curl/8.5.0"), ClaimedOs::Unknown);
    }

    #[test]
    fn uadata_preferred() {
        let r = BrowserReport {
            user_agent: Some(FF_LINUX.into()),
            ua_data: Some(UaData {
                platform: Some("Windows".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(claimed_os(&r), (ClaimedOs::Windows, OsSource::UaData));
    }

    #[test]
    fn platform_fallback_and_ipad() {
        let r = BrowserReport {
            platform: Some("Win32".into()),
            ..Default::default()
        };
        assert_eq!(claimed_os(&r).0, ClaimedOs::Windows);
        let r = BrowserReport {
            user_agent: Some(SAFARI_MAC.into()),
            max_touch_points: Some(5),
            ..Default::default()
        };
        assert_eq!(claimed_os(&r).0, ClaimedOs::Ios);
    }

    #[test]
    fn desktop_detection() {
        let r = |ua: &str| BrowserReport {
            user_agent: Some(ua.into()),
            ..Default::default()
        };
        assert!(is_desktop_browser(&r(CHROME_WIN), ClaimedOs::Windows));
        assert!(!is_desktop_browser(&r(CHROME_ANDROID), ClaimedOs::Android));
        assert!(!is_desktop_browser(&r("curl/8"), ClaimedOs::Unknown));
    }
}
