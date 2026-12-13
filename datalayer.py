"""Data-access layer: reads and writes the input, output and CWE resource files.

All paths are relative to the repository root, so scripts must be run from there.
"""
import csv
import json
import pandas
import xml.etree.ElementTree as ET

# Directory of the generated JSON datasets. pipeline.py --output-dir changes it so
# that a new collection does not overwrite the frozen snapshot used by the paper.
OUTPUT_DIR = "./output"

def load_target_projects():
    """Return the monitored upstream projects listed in input/target.json."""
    targets = []
    with open('./input/target.json', encoding='utf-8') as json_file:
        targets = json.load(json_file)
    return targets

def load_mined_cves():
    """Return the CVE identifiers per project obtained from NVD CPE queries (output/CVEs.json)."""
    mined_cves = []
    with open(f"{OUTPUT_DIR}/CVEs.json", "r", encoding="utf-8") as json_file:
        mined_cves = json.load(json_file)
    return mined_cves


def save_mined_cves(mined_cves):
    """Write the CVE identifiers per project obtained from NVD to output/CVEs.json."""
    with open(f"{OUTPUT_DIR}/CVEs.json", "w", encoding="utf-8") as json_file:
        json.dump(mined_cves, json_file, indent=4)


def load_mined_ghsas():
    """Return the GitHub Security Advisories per project (output/GHSAs.json)."""
    mined_ghsas = []
    with open(f"{OUTPUT_DIR}/GHSAs.json", "r", encoding="utf-8") as json_file:
        mined_ghsas = json.load(json_file)
    return mined_ghsas


def save_mined_ghsas(mined_ghsas):
    """Write the GitHub Security Advisories per project to output/GHSAs.json."""
    with open(f"{OUTPUT_DIR}/GHSAs.json", "w", encoding="utf-8") as json_file:
        json.dump(mined_ghsas, json_file, indent=4)


def load_updated_cves():
    """Return the merged NVD + GitHub Advisory CVE identifiers (output/CVEs_UP.json)."""
    updated_cves = []
    with open(f"{OUTPUT_DIR}/CVEs_UP.json", "r", encoding="utf-8") as json_file:
        updated_cves = json.load(json_file)
    return updated_cves


def save_updated_cves(updated_cves):
    """Write the merged NVD + GitHub Advisory CVE identifiers to output/CVEs_UP.json."""
    with open(f"{OUTPUT_DIR}/CVEs_UP.json", "w", encoding="utf-8") as json_file:
        json.dump(updated_cves, json_file, indent=4)

def load_detailed_cves():
    """Return the enriched CVE records used by RQ1 and RQ2 (output/CVEs_DT.json)."""
    detailed_cves = []
    with open(f"{OUTPUT_DIR}/CVEs_DT.json", "r", encoding="utf-8") as json_file:
        detailed_cves = json.load(json_file)
    return detailed_cves


def save_detailed_cves(detailed_cves):
    """Write the enriched CVE records to output/CVEs_DT.json."""
    with open(f"{OUTPUT_DIR}/CVEs_DT.json", "w", encoding="utf-8") as json_file:
        json.dump(detailed_cves, json_file, indent=4)


def load_cves_fixes():
    """Return the fixing-commit metadata used by RQ3 (output/CVE_Fixes.json)."""
    mined_fixes = []
    with open(f"{OUTPUT_DIR}/CVE_Fixes.json", "r", encoding="utf-8") as json_file:
        mined_fixes = json.load(json_file)
    return mined_fixes


def save_cves_fixes(mined_fixes):
    """Write the fixing-commit metadata to output/CVE_Fixes.json."""
    with open(f"{OUTPUT_DIR}/CVE_Fixes.json", "w", encoding="utf-8") as json_file:
        json.dump(mined_fixes, json_file, indent=4) 

        
def to_data_frame(records):
    """Convert a list of records (dicts) into a pandas DataFrame."""
    return pandas.DataFrame(records)

def to_dict(records):
    """Convert a pandas DataFrame back into a list of records (dicts)."""
    return records.to_dict(orient="records")

def load_CWE_list():
    """Parse the CWE List 4.20 XML and return one dict per weakness (ID, name, abstraction, structure, status, description)."""
    tree = ET.parse("./resources/CWEListVersion4_20.xml")
    root = tree.getroot()
    # CWE XML uses namespaces, so we extract the namespace dynamically
    namespace = root.tag.split("}")[0].strip("{")
    ns = {"cwe": namespace}
    cwe_list = []
    for cwe in root.findall(".//cwe:Weakness", ns):
        cwe_data = {
            "ID": cwe.get("ID"),
            "Name": cwe.get("Name"),
            "Abstraction": cwe.get("Abstraction"),
            "Structure": cwe.get("Structure"),
            "Status": cwe.get("Status"),
            "Description": None
        }

        description = cwe.find("cwe:Description", ns)
        if description is not None and description.text:
            cwe_data["Description"] = description.text.strip()
        cwe_list.append(cwe_data)

    return cwe_list

def get_cwe_name(cwe_id, cwe_list):
    """Return the name of weakness ``cwe_id`` (numeric string) from ``cwe_list``, or None if absent."""
    for cwe in cwe_list:
        if cwe["ID"] == cwe_id:
            return cwe["Name"]
    return None

def load_CWE_Top_25():
    """Return the CWE Top 25 entries (year, rank, ID) from resources/CWETop25.csv."""
    cwe_top_25 = []
    with open("./resources/CWETop25.csv", 'r', encoding='utf-8-sig') as file:
        reader = csv.DictReader(file, delimiter=';')
        for row in reader:
            cwe_top_25.append({
                "Year": row["Year"],
                "Rank": row["Rank"],
                "ID": row["ID"]
            })
    return cwe_top_25
def is_in_CWE_Top_25_2025(cwe_id, cwe_top_25):
    """Return True if ``cwe_id`` is in the 2025 CWE Top 25."""
    for cwe in cwe_top_25:
        if cwe["ID"] == cwe_id and cwe["Year"] == "2025":
            return True
    return False

def is_in_CWE_Top_25_2024(cwe_id, cwe_top_25):
    """Return True if ``cwe_id`` is in the 2024 CWE Top 25."""
    for cwe in cwe_top_25:
        if cwe["ID"] == cwe_id and cwe["Year"] == "2024":
            return True
    return False

def load_CWE_Top_10_KEV():
    """Return the CWE Top 10 KEV entries (year, rank, ID) from resources/CWETop10KEV.csv."""
    cwe_top_10_kev = []
    with open("./resources/CWETop10KEV.csv", 'r', encoding='utf-8-sig') as file:
        reader = csv.DictReader(file, delimiter=';')
        for row in reader:
            cwe_top_10_kev.append({
                "Year": row["Year"],
                "Rank": row["Rank"],
                "ID": row["ID"]
            })
    return cwe_top_10_kev

def is_in_CWE_Top_10_KEV_2025(cwe_id, cwe_top_10_kev):
    """Return True if ``cwe_id`` is in the 2025 CWE Top 10 KEV list."""
    for cwe in cwe_top_10_kev:
        if cwe["ID"] == cwe_id and cwe["Year"] == "2025":
            return True
    return False

def is_in_CWE_Top_10_KEV_2024(cwe_id, cwe_top_10_kev):
    """Return True if ``cwe_id`` is in the 2024 CWE Top 10 KEV list."""
    for cwe in cwe_top_10_kev:
        if cwe["ID"] == cwe_id and cwe["Year"] == "2024":
            return True
    return False