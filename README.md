# Sentinel-AI: Vulnerability Prioritization Engine

Sentinel-AI is a Python-based Vulnerability Prioritization Engine designed to bridge the gap between known threats and actionable intelligence.

## Business Value of Risk-Based Prioritization

In modern enterprise security, patching every vulnerability is an operational impossibility. Most vulnerabilities, while theoretically dangerous, are never weaponized in the wild. Traditional prioritization using CVSS (Common Vulnerability Scoring System) often over-alerts on theoretical risks while missing practical ones.

Risk-based prioritization, driven by tools like Sentinel-AI, transforms vulnerability management by:

1. **Focusing on Exploited Vulnerabilities:** By ingesting the **CISA Known Exploited Vulnerabilities (KEV)** catalog, we ensure our immediate focus is on vulnerabilities that adversaries are actively using today.
2. **Predictive Probability Assessment:** By integrating the **FIRST.org EPSS (Exploit Prediction Scoring System)**, we calculate the statistical probability that a vulnerability will be exploited in the next 30 days.
3. **Optimizing Resource Allocation:** Prioritizing by mathematically proven risk (EPSS) combined with confirmed real-world usage (KEV) allows security teams to direct their limited patching resources precisely where they mitigate the most business risk.
4. **Reducing MTTR (Mean Time To Remediate):** Having a prioritized, ranked list means critical assets are protected faster, tangibly reducing the organization's attack surface and potential downtime from cyber incidents.

---

## Technical Overview

The Sentinel-AI script:
- Fetches live data from the CISA KEV JSON feed.
- Integrates with the FIRST.org EPSS API to retrieve exploit probabilities.
- Merges the datasets and ranks all KEV vulnerabilities by their EPSS probability score.
- Outputs the top 5 highest-risk vulnerabilities for executive review.

## Setup and Usage

1. Install requirements:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the engine:
   ```bash
   python sentinel_ai.py
   ```
