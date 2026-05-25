import csv
import json
import pandas
import xml.etree.ElementTree as ET

def load_target_projects():
    targets = []
    with open('./input/target.json') as json_file:
        targets = json.load(json_file)
    return targets

def load_mined_cves():
    mined_cves = []
    with open("./output/CVEs.json", "r") as json_file:
        mined_cves = json.load(json_file)
    return mined_cves


def save_mined_cves(mined_cves):
    with open("./output/CVEs.json", "w") as json_file:
        json.dump(mined_cves, json_file, indent=4)


def load_mined_ghsas():
    mined_ghsas = []
    with open("./output/GHSAs.json", "r") as json_file:
        mined_ghsas = json.load(json_file)
    return mined_ghsas


def save_mined_ghsas(mined_ghsas):
    with open("./output/GHSAs.json", "w") as json_file:
        json.dump(mined_ghsas, json_file, indent=4)


def load_updated_cves():
    updated_cves = []
    with open("./output/CVEs_UP.json", "r") as json_file:
        updated_cves = json.load(json_file)
    return updated_cves


def save_updated_cves(updated_cves):
    with open("./output/CVEs_UP.json", "w") as json_file:
        json.dump(updated_cves, json_file, indent=4)

def load_detailed_cves():
    detailed_cves = []
    with open("./output/CVEs_DT.json", "r") as json_file:
        detailed_cves = json.load(json_file)
    return detailed_cves


def save_detailed_cves(detailed_cves):
    with open("./output/CVEs_DT.json", "w") as json_file:
        json.dump(detailed_cves, json_file, indent=4)


def load_cves_fixes():
    mined_fixes = []
    with open("./output/CVE_Fixes.json", "r") as json_file:
        mined_fixes = json.load(json_file)
    return mined_fixes


def save_cves_fixes(mined_fixes):
    with open("./output/CVE_Fixes.json", "w") as json_file:
        json.dump(mined_fixes, json_file, indent=4) 

        
def to_data_frame(records):
    return pandas.DataFrame(records)

def to_dict(records):
    return records.to_dict(orient="records")

def load_CWE_list():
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
    for cwe in cwe_list:
        if cwe["ID"] == cwe_id:
            return cwe["Name"]
    return None

def load_CWE_Top_25():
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
    for cwe in cwe_top_25:
        if cwe["ID"] == cwe_id and cwe["Year"] == "2025":
            return True
    return False

def is_in_CWE_Top_25_2024(cwe_id, cwe_top_25):
    for cwe in cwe_top_25:
        if cwe["ID"] == cwe_id and cwe["Year"] == "2024":
            return True
    return False

def load_CWE_Top_10_KEV():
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
    for cwe in cwe_top_10_kev:
        if cwe["ID"] == cwe_id and cwe["Year"] == "2025":
            return True
    return False

def is_in_CWE_Top_10_KEV_2024(cwe_id, cwe_top_10_kev):
    for cwe in cwe_top_10_kev:
        if cwe["ID"] == cwe_id and cwe["Year"] == "2024":
            return True
    return False