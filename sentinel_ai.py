import requests
import time

# URLs for our data sources
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"

def fetch_kev_data():
    print("[*] Fetching CISA Known Exploited Vulnerabilities (KEV) catalog...")
    try:
        response = requests.get(CISA_KEV_URL)
        response.raise_for_status()
        data = response.json()
        vulns = data.get("vulnerabilities", [])
        print(f"[+] Successfully fetched {len(vulns)} vulnerabilities from CISA KEV.")
        return vulns
    except Exception as e:
        print(f"[-] Error fetching KEV data: {e}")
        return []

def fetch_epss_scores(cves):
    print("[*] Fetching FIRST.org EPSS probabilities...")
    # EPSS API performs best when batched. Let's do batches of 100 CVEs.
    chunk_size = 100
    epss_scores = {}
    
    total_chunks = (len(cves) // chunk_size) + (1 if len(cves) % chunk_size > 0 else 0)
    
    for i in range(0, len(cves), chunk_size):
        chunk = cves[i:i+chunk_size]
        cve_str = ",".join(chunk)
        
        try:
            url = f"{FIRST_EPSS_URL}?cve={cve_str}"
            response = requests.get(url)
            if response.status_code == 200:
                data = response.json()
                for item in data.get("data", []):
                    cve_id = item.get("cve")
                    epss = float(item.get("epss", 0.0))
                    epss_scores[cve_id] = epss
            else:
                print(f"[-] WARNING: Received status code {response.status_code} for a batch of CVEs.")
        except Exception as e:
            print(f"[-] Error fetching EPSS chunk: {e}")
            
        print(f"    - Processed chunk {i // chunk_size + 1}/{total_chunks}...")
        # Small delay to respect rate limits
        time.sleep(0.1)
        
    print(f"[+] Successfully fetched EPSS scores for {len(epss_scores)} CVEs.")
    return epss_scores

def main():
    print("="*60)
    print("Sentinel-AI: Vulnerability Prioritization Engine")
    print("="*60)
    
    # 1. Fetch KEV data
    kev_vulns = fetch_kev_data()
    if not kev_vulns:
        return

    # 2. Extract CVE IDs
    cve_ids = [v["cveID"] for v in kev_vulns]
    
    # 3. Fetch EPSS Data
    epss_scores = fetch_epss_scores(cve_ids)
    
    # 4. Merge Datasets
    print("[*] Merging datasets and calculating prioritization ranking...")
    combined_data = []
    
    for vuln in kev_vulns:
        cve = vuln["cveID"]
        epss_prob = epss_scores.get(cve, 0.0)
        
        combined_data.append({
            "cve": cve,
            "vendor": vuln.get("vendorProject", "Unknown"),
            "product": vuln.get("product", "Unknown"),
            "name": vuln.get("vulnerabilityName", "Unknown"),
            "dateAdded": vuln.get("dateAdded", ""),
            "epss": epss_prob
        })
        
    # 5. Rank by EPSS Score (Probability of next 30-day exploitation)
    combined_data.sort(key=lambda x: x["epss"], reverse=True)
    
    print("\n" + "="*60)
    print("TOP 5 HIGHEST-RISK VULNERABILITIES")
    print("="*60)
    
    for i in range(min(5, len(combined_data))):
        v = combined_data[i]
        print(f"Rank {i+1}: {v['cve']} - {v['vendor']} {v['product']}")
        print(f"  Vulnerability : {v['name']}")
        print(f"  EPSS Score    : {v['epss']:.5f} ({(v['epss'] * 100):.2f}% chance of exploitation)")
        print(f"  Date Added    : {v['dateAdded']}")
        print("-" * 60)

if __name__ == "__main__":
    main()
