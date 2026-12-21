# Every tool Watchtower can drive. Each name has a wrapper module in this
# package with a run(target, **kwargs) function, and an install step in
# install_tools.sh.
ALL_TOOLS = (
    "nmap", "masscan", "naabu", "httpx", "whatweb", "wafw00f",
    "katana", "gau", "subfinder", "amass", "dnsrecon", "dnsx",
    "nuclei", "nikto", "sqlmap", "wpscan", "testssl", "sslyze",
    "gobuster", "ffuf", "arjun", "xsstrike", "gitleaks", "trufflehog",
    "cmseek", "retire", "dalfox", "kiterunner",
    # White-box (SAST): read source code, not a live target. They need a
    # --source (git URL or local path); without one they skip cleanly.
    "semgrep", "bandit", "njsscan",
)

# Tools that analyse source code rather than a live target. Used to route the
# run's source to them, to tag their findings, and to drive black-box vs
# white-box correlation.
WHITEBOX_TOOLS = frozenset({"semgrep", "bandit", "njsscan"})
