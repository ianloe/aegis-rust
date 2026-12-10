use std::collections::HashMap;

pub fn escape_csv_cell(value: &str) -> String {
    let mut s = value.to_string();
    let trimmed_leading = s.trim_start_matches([' ', '\t', '\r']);
    if trimmed_leading.starts_with(['=', '+', '-', '@']) || s.starts_with(['\t', '\r']) {
        s = format!("'{s}");
    }
    if s.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn to_csv(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = Vec::with_capacity(rows.len() + 1);
    out.push(
        headers
            .iter()
            .map(|h| escape_csv_cell(h))
            .collect::<Vec<_>>()
            .join(","),
    );
    for row in rows {
        out.push(
            row.iter()
                .map(|c| escape_csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    out.join("\r\n")
}

pub struct ParsedCsv {
    pub headers: Vec<String>,
    pub rows: Vec<HashMap<String, String>>,
}

pub fn parse_csv(input: &str) -> ParsedCsv {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(clean.as_bytes());

    let headers: Vec<String> = rdr
        .headers()
        .map(|h| h.iter().map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();

    let mut rows = Vec::new();
    for result in rdr.records() {
        if let Ok(record) = result {
            if record.iter().all(|c| c.trim().is_empty()) {
                continue;
            }
            let mut map = HashMap::new();
            for (idx, h) in headers.iter().enumerate() {
                map.insert(
                    h.clone(),
                    record.get(idx).map(|s| s.trim().to_string()).unwrap_or_default(),
                );
            }
            rows.push(map);
        }
    }

    ParsedCsv { headers, rows }
}
