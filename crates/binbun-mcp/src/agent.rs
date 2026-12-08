//! Who the client is: the agent, named as binbun shows it.

use rmcp::model::Implementation;

/// Who the client is: its name as binbun shows it (`Codex`, `Claude
/// Code`) and its version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agent {
    /// Its name.
    pub name: String,
    /// Its version, if it gave one.
    pub version: Option<String>,
}

/// The harnesses known, by the `clientInfo.name` each sends (a proxy's
/// ` (via …)` cut): the name binbun shows them by.
const KNOWN: [(&str, &str); 14] = [
    ("codex-mcp-client", "Codex"),
    ("claude-code", "Claude Code"),
    ("cursor-vscode", "Cursor"),
    ("cursor", "Cursor"),
    ("gemini-cli-mcp-client", "Gemini CLI"),
    ("opencode", "OpenCode"),
    ("pi", "Pi"),
    ("omp-coding-agent", "omp"),
    ("fx", "Fx"),
    ("antigravity-client", "Antigravity"),
    ("q dev cli", "Kiro"),
    ("tbh", "Muse"),
    ("codex", "Codex"),
    ("gemini-cli", "Gemini CLI"),
];

impl Agent {
    /// The agent the MCP client `client` is.
    pub(crate) fn of(client: &Implementation) -> Self {
        let version = Some(client.version.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        Self {
            name: name(client),
            version,
        }
    }
}

/// The name binbun shows the MCP client `client` by: a known harness's
/// (`codex-mcp-client`: `Codex`), else its title, else its name as sent.
fn name(client: &Implementation) -> String {
    let id = client
        .name
        .split(" (via ")
        .next()
        .unwrap_or(&client.name)
        .trim();
    if let Some((_, name)) = KNOWN
        .iter()
        .find(|(known, _)| id.eq_ignore_ascii_case(known))
    {
        return (*name).to_owned();
    }
    // Grok names itself after the server: `grok-shell-binbun`.
    if id.starts_with("grok-shell-") {
        return "Grok".to_owned();
    }
    let title = client.title.as_deref().map(str::trim).unwrap_or_default();
    let name = if title.is_empty() { id } else { title };
    if name.is_empty() {
        "Agent".to_owned()
    } else {
        name.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use rmcp::model::Implementation;

    use super::name;

    fn client(name: &str, title: Option<&str>) -> Implementation {
        let mut client = Implementation::new(name, "1.0.0");
        client.title = title.map(str::to_owned);
        client
    }

    /// Known harnesses by the id they send (a proxy's suffix cut, any
    /// case), else the client's title, else its name as sent.
    #[test]
    fn a_client_is_named_by_its_harness_else_its_title_else_its_name() {
        assert_eq!(name(&client("codex-mcp-client", Some("Codex"))), "Codex");
        assert_eq!(name(&client("claude-code", None)), "Claude Code");
        assert_eq!(
            name(&client("cursor-vscode (via mcp-remote 0.1.37)", None)),
            "Cursor"
        );
        assert_eq!(name(&client("Cursor", None)), "Cursor");
        assert_eq!(name(&client("gemini-cli-mcp-client", None)), "Gemini CLI");
        assert_eq!(name(&client("omp-coding-agent", None)), "omp");
        assert_eq!(name(&client("pi", None)), "Pi");
        assert_eq!(name(&client("grok-shell-binbun", None)), "Grok");
        assert_eq!(name(&client("Q DEV CLI", None)), "Kiro");
        assert_eq!(name(&client("zed-agent", Some("Zed Agent"))), "Zed Agent");
        assert_eq!(name(&client("zed-agent", None)), "zed-agent");
        assert_eq!(name(&client(" ", None)), "Agent");
    }
}
