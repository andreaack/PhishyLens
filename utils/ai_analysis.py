import os
import requests

SYSTEM_PROMPT = """You are a senior SOC analyst and threat intelligence expert. 
You analyze cybersecurity indicators and produce detailed, professional threat assessments.
Your analysis must be specific, technical, and actionable.
Never be vague. Always explain the threat type, attacker behavior, and real-world impact.
Write in clear paragraphs. No bullet points. No markdown headers. No emojis."""

def get_ai_analysis(mode: str, input_val: str, findings: list, verdict: str, score: int) -> str:
    key = os.getenv("OPENROUTER_API_KEY", "")
    if not key:
        return ""

    # Build findings summary for the prompt
    findings_text = ""
    for f in findings:
        findings_text += f"\n- [{f.get('severity','?')}] {f.get('name','')}: {f.get('evidence','')}. {f.get('description','')}"

    prompt = f"""Analyze the following cybersecurity indicator as a senior SOC analyst.

Type: {mode.upper()}
Indicator: {input_val}
Risk Verdict: {verdict}
Risk Score: {score}%

Detected Findings:
{findings_text}

Write a detailed threat analysis covering ALL of the following:

1. THREAT CLASSIFICATION — What specific type of threat is this? (e.g. botnet node, phishing infrastructure, C2 server, credential harvester, malware dropper, scanner, spam source, etc.) Be specific.

2. ATTACKER BEHAVIOR — What has this indicator been used for? What activities has the attacker conducted? What techniques are being used based on the evidence?

3. THREAT CONTEXT — Why are these specific findings dangerous when combined? Explain the relationship between the indicators and what they reveal about the attacker's intent.

4. POTENTIAL IMPACT — Who are the likely targets? What is the real-world consequence if a user or system interacts with this indicator?

5. ANALYST RECOMMENDATIONS — What should a SOC analyst do right now? Be specific: block, investigate, escalate, monitor, quarantine?

Write 4-6 sentences per section. Be direct and technical. Assume the reader is a junior SOC analyst who needs to understand both the what and the why."""

    try:
        r = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://phishylens.local",
            },
            json={
                "model": os.getenv("AI_MODEL", "deepseek/deepseek-chat"),
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user",   "content": prompt},
                ],
                "max_tokens": 1200,
                "temperature": 0.3,
            },
            timeout=30,
        )
        if r.ok:
            return r.json()["choices"][0]["message"]["content"].strip()
        return ""
    except Exception:
        return ""