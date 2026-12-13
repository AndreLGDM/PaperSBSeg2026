"""Steps 1-5 of the six-step workflow in the paper (Figure 1): data collection.

Step 6 ("generate results") is results.py. Run ``python pipeline.py`` with
NVD_API_KEY and GITHUB_TOKEN set. Each step writes a JSON file under the
directory given by --output-dir (default: output-new/, so the frozen snapshot in
output/ used to reproduce the paper results is preserved) and logs progress to
pipeline.log.
"""
import datalayer, util
import time
import logging
import requests
import os
from urllib.parse import urlparse

logging.basicConfig(filename='pipeline.log', 
                    encoding='utf-8', 
                    level=logging.DEBUG,
                    format="%(asctime)s | %(levelname)s | %(message)s",
                    datefmt="%Y-%m-%d %H:%M:%S")
logger = logging.getLogger(__name__)


#########################################
#[Step-1] Mining CVEs from NVD Database #
#########################################

def mine_cves(nvdlib_token=None):
    """Stage 1: query the NVD CVE API 2.0 with each CPE version in input/target.json and save the CVE IDs per project."""
    headers = {"apiKey": nvdlib_token}
    mined_cves = []
    targets = datalayer.load_target_projects()

    for target in targets:
        logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Fetching CVEs.")
        record = {
            "github_owner": target.get('github_owner'), 
            "github_repo": target.get('github_repo'),
            "vulnerabilities": []
        }
        cpe_versions = target.get('cpe_versions', [])
        cves_ids_list = []
        logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Analyzing CPE versions.")
        for version in cpe_versions:
            cpe_uri = f"cpe:2.3:a:{target.get('cpe_vendor')}:{target.get('cpe_product')}:{version}:*:*:*:*:{target.get('cpe_target_sw', '*')}:*:*"
            cve_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName={cpe_uri}"
            logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Requesting CVEs for CPE URI: {cpe_uri}")
            resp = requests.get(cve_url, headers=headers)
            resp.raise_for_status()
            resp_content = resp.json()
            vulnerabilities = resp_content.get("vulnerabilities", [])
            cves_ids_list.extend(util.get_cves_ids(vulnerabilities))
            time.sleep(1)

        record["vulnerabilities"].extend(list(set(cves_ids_list)))

        if len(record["vulnerabilities"]) > 0:
            logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Adding {len(record['vulnerabilities'])} CVEs.")
            mined_cves.append(record)
            
        logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Saving CVEs.")
        datalayer.save_mined_cves(mined_cves)


#######################################################
# [Step-2] Mining GHSAs from GitHub Advisory Database #
#######################################################

def mine_ghsas(github_token=None) -> None:
    """Stage 2: list the GitHub Security Advisories of each target repository and save their GHSA/CVE IDs."""
    mined_ghsas = []
    targets = datalayer.load_target_projects()
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {github_token}",
    }
    
    for target in targets:
        logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Fetching GHSAs.")
        record = {
            "github_owner": target.get('github_owner'), 
            "github_repo": target.get('github_repo'),
            "advisories": []
        }
        advisories_url = f"https://api.github.com/repos/{target.get('github_owner')}/{target.get('github_repo')}/security-advisories"
        logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Requesting GHSAs from: {advisories_url}")

        resp = requests.get(advisories_url, headers=headers)
        resp.raise_for_status()
        advisories = resp.json()

        for advisory in advisories:
            logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Processing advisory: {advisory.get('ghsa_id')}")
            record["advisories"].append({
                "ghsa_id": advisory.get("ghsa_id"),
                "cve_id": advisory.get("cve_id")
            })
        
        if len(record["advisories"]) > 0:
            logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Adding {len(record['advisories'])} GHSAs.")
            mined_ghsas.append(record)
            
        time.sleep(1)
        logger.debug(f"[{target.get('github_owner')}/{target.get('github_repo')}] Saving GHSAs.")
        datalayer.save_mined_ghsas(mined_ghsas)


#################################################
# [Step-3] Updating CVEs with GHSAs Information #
#################################################

def update_cves():
    """Stage 3: merge the CVE IDs found via NVD with those linked to GitHub advisories (output/CVEs_UP.json)."""

    cves = datalayer.load_mined_cves()
    cves_map = {}
    for cve in cves:
        cves_map[(cve.get('github_owner'), cve.get('github_repo'))] = cve.get('vulnerabilities')


    ghsas = datalayer.load_mined_ghsas()
    ghsas_map = {}
    for ghsa in ghsas:
        key = (ghsa.get('github_owner'), ghsa.get('github_repo'))
        cves_linked_to_ghsa = []

        for advisory in ghsa.get("advisories", []):
            cve_id = advisory.get('cve_id')
            if cve_id is not None and cve_id != "":
                cves_linked_to_ghsa.append(cve_id)
        
        if len(cves_linked_to_ghsa) > 0:
            ghsas_map[key] = list(set(cves_linked_to_ghsa))

    for key in ghsas_map.keys():
        if cves_map.get(key) is not None:
            len_before = len(cves_map[key])
            cves_map[key] = list(set(cves_map[key] + ghsas_map[key]))
            len_after = len(cves_map[key])
            logger.debug(f"[{key[0]}/{key[1]}] Updating: length CVEs {len_before} -> {len_after}.")
        else:
            cves_map[key] = list(set(ghsas_map[key]))
            len_after = len(cves_map[key])
            logger.debug(f"[{key[0]}/{key[1]}] Updating: length CVEs {0} -> {len_after}.")

    updated_cves = []
    for key, cve_list in cves_map.items():
         updated_cves.append({
             "github_owner": key[0],
             "github_repo": key[1],
             "vulnerabilities": cve_list
         })

    
    logger.debug(f"[{cve.get('github_owner')}/{cve.get('github_repo')}] Updating CVEs.")
    datalayer.save_updated_cves(updated_cves)


################################
# [Step-4] Mining CVEs Details #
################################
     
def mine_cves_details(nvdlib_token=None):
    """Stage 4: fetch each CVE from NVD and enrich it with CVSS, severity, CWE and reference URLs."""
    headers = {"apiKey": nvdlib_token}
    mined_cves = []
    cves = datalayer.load_updated_cves()

    for cve in cves:
        logger.debug(f"[{cve.get('github_owner')}/{cve.get('github_repo')}] Fetching CVEs details.")
        extra = {
            "github_owner": cve.get("github_owner"),
            "github_repo": cve.get("github_repo")
        }

        for cve_id in cve.get("vulnerabilities", []):
            cve_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
            logger.debug(f"[{cve.get('github_owner')}/{cve.get('github_repo')}] Requesting details for CVE ID {cve_id}.")
            resp = requests.get(cve_url, headers=headers)
            resp.raise_for_status()
            resp_content = resp.json()
            vulnerabilities = resp_content.get("vulnerabilities", [])

            if len(vulnerabilities) > 0:
                for vulnerability in vulnerabilities:
                    record = util.process_cve(vulnerability.get("cve", {}), extra)
                    logger.debug(f"[{cve.get('github_owner')}/{cve.get('github_repo')}] Adding details for CVE ID {cve_id}.")
                    mined_cves.append(record)
            else:
                logger.debug(f"[{cve.get('github_owner')}/{cve.get('github_repo')}] No details found for CVE ID {cve_id}.")
                
            time.sleep(1)

    logger.debug(f"[{cve.get('github_owner')}/{cve.get('github_repo')}] Saving CVEs details.")
    datalayer.save_detailed_cves(mined_cves)

###############################################################################
# [Step-5] Mining Fixing Commits Information linked to CVEs from NVD Database #
###############################################################################

def retrieve_fixing_commit_info(github_token=None, url:str=None):
    """Return file/addition/deletion/change counts for the GitHub commit at ``url``, or None on HTTP error."""
    owner, repo, sha = util.parse_github_fixing_commit_url(url)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {github_token}",
        "User-Agent": "commit-files-script",
    }
    logger.debug(f"[{owner}/{repo}] Retrieving fixing commit information with SHA {sha}.")
    response = requests.get(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}", headers=headers)
    
    if response.status_code == 200:
        files_map = {
            "no_files": 0,
            "additions": 0,
            "deletions": 0,
            "changes": 0
        }
        response = response.json()
        
        for file in response.get("files"):
            files_map["no_files"] += 1
            files_map["additions"] += file["additions"]
            files_map["deletions"] += file["deletions"]
            files_map["changes"] += file["changes"]
        
        return files_map
    
    return None

def mine_cves_fixing_commits(github_token=None) -> None:
    """Stage 5: collect statistics for every GitHub fixing commit referenced by the enriched CVEs."""
    cve_fixes = []
    records = datalayer.load_detailed_cves()

    for record in records:
        logger.debug(f"[{record.get('github_owner')}/{record.get('github_repo')}] Fetching fixing commits for CVE ID {record.get('cve_id')}.")
        cve_fixing_commit = {
                "cve_id": record.get('cve_id'),
                "github_owner": record.get('github_owner'),
                "github_repo": record.get('github_repo'),
                "fixes" : []
        }            
        for url in record.get("url_list"):
            if url is not None and util.is_github_fixing_commit_url(url):
                sha = util.extract_fixing_commit_sha(url)
                files_map = retrieve_fixing_commit_info(github_token, url)
                if files_map is not None:
                    cve_fixing_commit["fixes"].append({
                        "commit_sha": sha,
                        "commit_url": url,
                        "no_files": files_map["no_files"],
                        "additions": files_map["additions"],
                        "deletions": files_map["deletions"],
                        "changes": files_map["changes"],
                    })
                else:
                    logger.error(f"[{record.get('github_owner')}/{record.get('github_repo')}] Could not retrieve fixing commit {url}; recording zero counts.")
                    cve_fixing_commit["fixes"].append({
                        "commit_sha": sha,
                        "commit_url": url,
                        "no_files": 0,
                        "additions": 0,
                        "deletions": 0,
                        "changes": 0,
                    })

        
        if len(cve_fixing_commit["fixes"]) > 0:
            logger.debug(f"[{record.get('github_owner')}/{record.get('github_repo')}] Adding fixing commit {sha} for CVE ID {record.get('cve_id')}.")            
            cve_fixes.append(cve_fixing_commit)

    logger.debug(f"[{record.get('github_owner')}/{record.get('github_repo')}] Saving fixing commits information.")
    datalayer.save_cves_fixes(cve_fixes)

def start(nvdlib_token=None, github_token=None):
    """Run the five stages in order; requires both the NVD API key and the GitHub token."""
    if nvdlib_token is not None and github_token is not None:
        logger.debug("\n=====================================================================================")
        logger.debug("\n[Step-1 Start] Mining CVEs from NVD Database")
        mine_cves(nvdlib_token)
        logger.debug("\n[Step-1 Stop]")
        logger.debug("\n=====================================================================================")

        logger.debug("\n[Step-2 Start] Mining GHSAs from GitHub Advisory Database and Updating CVEs")
        mine_ghsas(github_token)
        logger.debug("\n[Step-2 Stop]")
        logger.debug("\n=====================================================================================")

        logger.debug("\n[Step-3 Start] Updating CVEs with GHSAs Information")
        update_cves()
        logger.debug("\n[Step-3 Stop]")
        logger.debug("\n=====================================================================================")        

        logger.debug("\n[Step-4 Start] Mining CVEs Details from NVD Database")
        mine_cves_details(nvdlib_token)
        logger.debug("\n[Step-4 Stop]")
        logger.debug("\n=====================================================================================")

        logger.debug("\n[Step-5 Start] Mining Fixing Commits Information linked to CVEs from NVD Database")
        mine_cves_fixing_commits(github_token)
        logger.debug("\n[Step-5 Stop]") 
        logger.debug("\n=====================================================================================")               
    else:
        logger.debug("Unable to run the pipeline, you must provide the NVD API and GitHub API access keys/tokens.")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Collect upstream vulnerability data (five stages).")
    parser.add_argument("--output-dir", default="./output-new",
                        help="directory for the generated JSON files (default: ./output-new; "
                             "use ./output only to deliberately replace the paper snapshot)")
    args = parser.parse_args()
    os.makedirs(args.output_dir, exist_ok=True)
    datalayer.OUTPUT_DIR = args.output_dir.rstrip("/")
    nvdlib_token = os.environ.get("NVD_API_KEY")
    github_token = os.environ.get("GITHUB_TOKEN")
    if nvdlib_token and github_token:
        import datetime, json
        started = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        start(nvdlib_token, github_token)
        with open(f"{datalayer.OUTPUT_DIR}/COLLECTION.json", "w", encoding="utf-8") as meta:
            json.dump({"collection_started_utc": started,
                       "collection_finished_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                       "input": "input/target.json"}, meta, indent=4)
    else:
        print("Set the NVD_API_KEY and GITHUB_TOKEN environment variables before running the pipeline.")
