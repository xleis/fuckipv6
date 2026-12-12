#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub destination: String,
    pub via: Option<String>,
    pub dev: Option<String>,
    pub metric: Option<u32>,
    pub raw: String,
}

impl RouteEntry {
    pub fn from_linux_ip_route_line(line: &str) -> Option<Self> {
        let line = line.trim();
        if line.is_empty() {
            return None;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            return None;
        }

        let mut via = None;
        let mut dev = None;
        let mut metric = None;

        let mut index = 1;
        while index < parts.len() {
            match parts[index] {
                "via" if index + 1 < parts.len() => {
                    via = Some(parts[index + 1].to_string());
                    index += 2;
                }
                "dev" if index + 1 < parts.len() => {
                    dev = Some(parts[index + 1].to_string());
                    index += 2;
                }
                "metric" if index + 1 < parts.len() => {
                    metric = parts[index + 1].parse().ok();
                    index += 2;
                }
                _ => {
                    index += 1;
                }
            }
        }

        Some(Self {
            destination: parts[0].to_string(),
            via,
            dev,
            metric,
            raw: line.to_string(),
        })
    }

    pub fn uses_interface(&self, interface: &str) -> bool {
        self.dev.as_deref() == Some(interface)
    }
}

pub fn parse_linux_ip_routes(output: &str) -> Vec<RouteEntry> {
    output
        .lines()
        .filter_map(RouteEntry::from_linux_ip_route_line)
        .collect()
}
