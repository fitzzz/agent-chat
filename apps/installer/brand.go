package main

// Every product name the installer prints lives here, mirroring the tokens in
// the repository's brand.toml, so a rename is a one-file change.
const (
	brandName     = "Agent Chat" // brand.toml display_name
	brandWordmark = "AGENT CHAT" // the pixel wordmark on Welcome
	brandCLI      = "agentchat"  // brand.toml [bins] cli
	brandSelf     = "agentchat-install"
	brandEnv      = "AGENTCHAT_" // brand.toml env_prefix
)

// sharePrompt is the one thing the person takes away from setup.
const sharePrompt = "Share this session on " + brandName + " and give me the link."

// selfHostedExample is the placeholder in the Self-hosted URL field.
const selfHostedExample = "https://chat.your-company.com"
