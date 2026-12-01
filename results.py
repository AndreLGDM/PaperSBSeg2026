"""Computes the paper results for RQ1, RQ2 and RQ3 from the committed datasets.

Each ``rqN_answer()`` returns ``(text, table)``: a textual summary with the
statistics reported in the paper and a Markdown table. Runs offline.
"""
import datalayer
import pandas
import util
import xml.etree.ElementTree as ET

# RQ1. What are the characteristics of CVEs affecting the upstream projects?
def rq1_answer():
    """RQ1: severity distribution, per-project counts and CVSS statistics of the CVEs (output/CVEs_DT.json)."""
    cves_dataset = datalayer.load_detailed_cves()

    dataset = datalayer.to_data_frame(cves_dataset)

    

    dataset["cve_id"] = dataset.apply(lambda row: "[" + row.cve_id + "](https://nvd.nist.gov/vuln/detail/" + row.cve_id + ")", axis=1)
    dataset["severity"] = dataset["cvss_vector"].apply(util.compute_severity_cvss)

    
    results_data = {}
    results_data["no_cves"] = dataset["cve_id"].count()
    results_data["no_critical"] = dataset[dataset["severity"] == "CRITICAL"]["cve_id"].count()
    results_data["no_high"] = dataset[dataset["severity"] == "HIGH"]["cve_id"].count()
    results_data["no_medium"] = dataset[dataset["severity"] == "MEDIUM"]["cve_id"].count()
    results_data["no_low"] = dataset[dataset["severity"] == "LOW"]["cve_id"].count()
    results_data["no_unknown"] = dataset["severity"].isna().sum()
    results_data["score_mean"] = dataset["cvss_score"].mean()
    results_data["score_median"] = dataset["cvss_score"].median()
    results_data["score_std"] = dataset["cvss_score"].std()
    results_data["score_max"] = dataset["cvss_score"].max()
    results_data["score_min"] = dataset["cvss_score"].min()


    projects = {}
    for index, row in dataset.iterrows():
        if projects.get(row["github_repo"]) is not None:
            projects[row["github_repo"]] += 1
        else:
            projects[row["github_repo"]] = 1

    projects = dict(sorted(projects.items(), key=lambda x:x[1], reverse=True))

    results_data["no_cves_per_project"] = ", ".join(["{} ({})".format(key, projects.get(key)) for key in projects.keys()])

    dataset = dataset.rename(columns={"github_owner": "Owner",
                                      "github_repo": "Repo",
                                      "cve_id": "CVE ID Number",
                                      "cve_status": "Status",
                                      "cvss_score": "Score",
                                      "severity": "Severity",
                                      "cwe_list": "CWE List"})

    dataset = dataset[["CVE ID Number", "Owner", "Repo", "Status", "Severity", "Score", "CWE List"]]

    text = """The table below details the CVEs affecting the MSG Android and iOS applications. 
    Overall, the mining process found {} CVEs. According to the CVSS standard, the CVE severity 
    is assigned according to the score range: LOW: 0.0 - 3.9, MEDIUM: 4.0 - 6.9, HIGH: 7.0 - 8.9, 
    and CRITICAL: 9.0 - 10.0. Our findings reveal that the severities of CVEs are distributed as follows: 
    {} LOW, {} MEDIUM, {} HIGH, {} CRITICAL, and {} UNKNOWN. The number of CVEs per project is: {}.
    The scores of CVEs ranges from {} up to {}, with mean = {}, median = {}, and std = {}. 
    """    

    text = text.format(results_data["no_cves"], results_data["no_low"],
                       results_data["no_medium"], results_data["no_high"],
                       results_data["no_critical"], results_data["no_unknown"],
                       results_data["no_cves_per_project"],
                       results_data["score_min"],
                       results_data["score_max"],
                       round(results_data["score_mean"], 2),
                       round(results_data["score_median"], 2),
                       round(results_data["score_std"], 2))

    return text, dataset.to_markdown(index=False)


def rq2_answer():
    """RQ2: distinct CWEs linked to the CVEs and their presence in CWE Top 25 / Top 10 KEV (2024, 2025)."""
    cves_dataset = datalayer.load_detailed_cves()
    dataset = datalayer.to_data_frame(cves_dataset)

    cwe_cve_list_map = {}
    cwe_project_list_map = {}
    for index, row in dataset.iterrows():
        cwe_full_list = row["cwe_list"]

        for cwe_id in cwe_full_list:
            if cwe_cve_list_map.get(cwe_id) is not None:
                cwe_cve_list_map[cwe_id].append(row["cve_id"])
            else:
                cwe_cve_list_map[cwe_id] = []
                cwe_cve_list_map[cwe_id].append(row["cve_id"])
            
            if cwe_project_list_map.get(cwe_id) is not None:
                cwe_project_list_map[cwe_id].append(row["github_repo"])
            else:
                cwe_project_list_map[cwe_id] = []
                cwe_project_list_map[cwe_id].append(row["github_repo"])

    column_headers = ["cwe_id", "name", "cwe_top_25_2025", 
                      "cwe_top_25_2024", "cwe_top_10_kev_2025",
                      "cwe_top_10_kev_2024", "projects", "cve_list"]

    # column_headers = ["cwe_id", "name", "projects", "cve_list"]
        
    cwe_list = datalayer.load_CWE_list()
    cwe_top_25 = datalayer.load_CWE_Top_25()
    cwe_top_10_kev = datalayer.load_CWE_Top_10_KEV()

    cwe_dataset = None
    for cwe_full_id in cwe_cve_list_map.keys():
        cwe_num_id = cwe_full_id.split("-")[1]
        record = {
            "cwe_id": cwe_full_id, 
            "name": datalayer.get_cwe_name(cwe_num_id, cwe_list),
            "cwe_top_25_2025": "Yes" if datalayer.is_in_CWE_Top_25_2025(cwe_full_id, cwe_top_25) else "No", 
            "cwe_top_25_2024": "Yes" if datalayer.is_in_CWE_Top_25_2024(cwe_full_id, cwe_top_25) else "No", 
            "cwe_top_10_kev_2025": "Yes" if datalayer.is_in_CWE_Top_10_KEV_2025(cwe_full_id, cwe_top_10_kev) else "No",
            "cwe_top_10_kev_2024": "Yes" if datalayer.is_in_CWE_Top_10_KEV_2024(cwe_full_id, cwe_top_10_kev) else "No",
            "projects": list(set(cwe_project_list_map.get(cwe_full_id))),
            "cve_list": list(set(cwe_cve_list_map.get(cwe_full_id)))
        }

        if cwe_dataset is None:
            cwe_dataset = pandas.DataFrame([record], columns=column_headers)            
        else:        
            new_row = pandas.DataFrame([record], columns=column_headers)
            cwe_dataset = pandas.concat([cwe_dataset, new_row], ignore_index=True)



    results_data = {}
    results_data["no_cwes"] = cwe_dataset["cwe_id"].count()
    results_data["no_cwe_in_top_25_2025"] = cwe_dataset[cwe_dataset["cwe_top_25_2025"] == "Yes"]["cwe_id"].count()
    results_data["no_cwe_in_top_25_2024"] = cwe_dataset[cwe_dataset["cwe_top_25_2024"] == "Yes"]["cwe_id"].count()
    results_data["no_cwe_in_top_10_kev_2025"] = cwe_dataset[cwe_dataset["cwe_top_10_kev_2025"] == "Yes"]["cwe_id"].count()
    results_data["no_cwe_in_top_10_kev_2024"] = cwe_dataset[cwe_dataset["cwe_top_10_kev_2024"] == "Yes"]["cwe_id"].count()

    top_cwes = {}
    cwe_names = {}
    cwe_top_25_and_top_10_kev_2025 = []
    cwe_top_25_and_top_10_kev_2024 = []
    for index, row in cwe_dataset.iterrows():
        top_cwes[row["cwe_id"]] = len(row["cve_list"])
        cwe_names[row["cwe_id"]] = row["name"]
        
        if row["cwe_top_25_2025"] == "Yes" and row["cwe_top_10_kev_2025"] == "Yes":
            cwe_top_25_and_top_10_kev_2025.append(row["cwe_id"])
        
        if row["cwe_top_25_2024"] == "Yes" and row["cwe_top_10_kev_2024"] == "Yes":
            cwe_top_25_and_top_10_kev_2024.append(row["cwe_id"])
    
    results_data["no_cwe_in_both_top_25_and_top_10_kev_2025"] = len(cwe_top_25_and_top_10_kev_2025)
    results_data["no_cwe_in_both_top_25_and_top_10_kev_2024"] = len(cwe_top_25_and_top_10_kev_2024)

    sorted_top_cwes = sorted(top_cwes.values(), reverse=True)
    num_values = len(sorted_top_cwes)
    top_20_percent_count = int(num_values * 0.20)
    threshold_value = 0
    if top_20_percent_count > 0:
        threshold_value = sorted_top_cwes[top_20_percent_count - 1]
    else:
        threshold_value = float('inf') # Handle case where 20% is zero
    
    highest_20_percent_items = {key: value for key, value in top_cwes.items() if value >= threshold_value}

    top_20_cwes = []
    for key in highest_20_percent_items.keys():
        top_20_cwes.append(str(cwe_names.get(key)) + " (" + str(top_cwes[key]) + ")")



    cwe_dataset["cwe_id"] = cwe_dataset.apply(lambda row: "[" + row.cwe_id + "](https://cwe.mitre.org/data/definitions/" + row.cwe_id.split("-")[1] + ")", axis=1)

    cwe_dataset = cwe_dataset.rename(columns={"cwe_id": "CWE ID Number", 
                                              "name": "Name",  
                                              "cwe_top_25_2025":"CWE TOP 25 (2025)", 
                                              "cwe_top_25_2024":"CWE TOP 25 (2024)",
                                              "cwe_top_10_kev_2025":"CWE TOP 10 KEV (2025)",
                                              "cwe_top_10_kev_2024":"CWE TOP 10 KEV (2024)",
                                              "projects":"Upstream Projects",
                                              "cve_list": "CVE List"})

    text = """The table below details the CWEs linked to the CVEs affecting the MSG Android and iOS 
    applications. Overall, the mining process found {} CWEs, where {} are listed in CWE TOP 25 (2025), 
    {} are listed in CWE TOP 25 (2024), {} are listed in CWE TOP 10 KEV (2025), {} are listed in CWE 
    TOP 10 KEV (2024), {} are in both in 2025, and {} are in both in 2024. The CWEs in both TOPs are: 
    2025: {}; and 2024: {}. The TOP 20% of weaknesses (CWEs) most linked with CVEs affecting the MSG 
    applications are: {}.
    """
     
    text = text.format(results_data["no_cwes"], 
                       results_data["no_cwe_in_top_25_2025"],
                       results_data["no_cwe_in_top_25_2024"],
                       results_data["no_cwe_in_top_10_kev_2025"],
                       results_data["no_cwe_in_top_10_kev_2024"],
                       results_data["no_cwe_in_both_top_25_and_top_10_kev_2025"],
                       results_data["no_cwe_in_both_top_25_and_top_10_kev_2024"],
                       ', '.join(cwe_top_25_and_top_10_kev_2025),
                       ', '.join(cwe_top_25_and_top_10_kev_2024),
                       ', '.join(top_20_cwes))

    return text, cwe_dataset.to_markdown(index=False)



def rq3_answer():
    """RQ3: size statistics of the fixing commits referenced by the CVEs (output/CVE_Fixes.json)."""
    dataset = datalayer.load_cves_fixes()
    
    dataset = datalayer.to_data_frame(dataset)

    dataset = pandas.json_normalize(
        dataset.to_dict(orient="records"),
        record_path="fixes",
        meta=["cve_id", "github_owner", "github_repo"],
    )

    dataset["commit_sha"] = dataset.apply(
        lambda row: f"[{row.commit_sha}]({row.commit_url})",
        axis=1,
    )

    dataset["cve_id"] = dataset["cve_id"].apply(
        lambda cve_id: f"[{cve_id}](https://nvd.nist.gov/vuln/detail/{cve_id})"
    )

    results_data = {}
    # results_data["no_fixed_cves"] = dataset["cve_id"].count()
    results_data["no_fixed_cves"] = dataset["cve_id"].nunique()

    cves_per_repo = (
        dataset[["github_repo", "cve_id"]]
        .drop_duplicates()
        ["github_repo"]
        .value_counts()
    )

    github_repos = []
    for repo, count in cves_per_repo.items():
        if count > 1:
            github_repos.append(f"{repo} ({count})")
    
    results_data["github_repo"] = ', '.join(github_repos)

    results_data["no_files_mean"] = dataset["no_files"].mean()
    results_data["no_files_median"] = dataset["no_files"].median()
    results_data["no_files_std"] = dataset["no_files"].std()
    results_data["no_files_max"] = dataset["no_files"].max()
    results_data["no_files_min"] = dataset["no_files"].min()

    results_data["changes_mean"] = dataset["changes"].mean()
    results_data["changes_median"] = dataset["changes"].median()
    results_data["changes_std"] = dataset["changes"].std()
    results_data["changes_max"] = dataset["changes"].max()
    results_data["changes_min"] = dataset["changes"].min()

    for column in ("additions", "deletions"):
        results_data[f"{column}_min"] = dataset[column].min()
        results_data[f"{column}_median"] = dataset[column].median()
        results_data[f"{column}_mean"] = dataset[column].mean()
        results_data[f"{column}_max"] = dataset[column].max()

    text = """The table below details the fixing commits of CVEs affecting the MSG Android and iOS applications. 
    Overall, the mining process found {} fixed CVEs. The number of CVEs per project is: {}. The number of changed 
    files ranges from {} up to {}, with mean = {:.3f}, median = {:.3f}, and std = {:.3f}. The number of changes ranges from {} 
    up to {}, with mean = {:.3f}, median = {:.3f}, and std = {:.3f}. 
    """
    text = text.format(results_data["no_fixed_cves"], 
                       results_data["github_repo"],
                       results_data["no_files_min"],
                       results_data["no_files_max"],
                       results_data["no_files_mean"],
                       results_data["no_files_median"],
                       results_data["no_files_std"],
                       results_data["changes_min"],
                       results_data["changes_max"],
                       results_data["changes_mean"],
                       results_data["changes_median"],
                       results_data["changes_std"])
    text += ("Additions range from {} up to {} (median = {:.2f}, mean = {:.2f}); "
             "deletions range from {} up to {} (median = {:.2f}, mean = {:.2f}).\n").format(
        results_data["additions_min"], results_data["additions_max"],
        results_data["additions_median"], results_data["additions_mean"],
        results_data["deletions_min"], results_data["deletions_max"],
        results_data["deletions_median"], results_data["deletions_mean"])

    dataset = dataset.sort_values(by=["github_repo", "cve_id"], ascending=True)


    dataset = dataset.rename(columns={"github_owner": "Owner",
                                      "github_repo": "Repo",
                                      "cve_id": "CVE ID Number",
                                      "commit_sha": "Fix Commit",
                                      "no_files": "No. Files",
                                      "additions": "Additions",
                                      "deletions": "Deletions",
                                      "changes": "Changes"})
    
    dataset = dataset[["Owner", "Repo", "CVE ID Number", "Fix Commit", "No. Files", "Additions", "Deletions", "Changes"]]

    return text, dataset.to_markdown(index=False)
