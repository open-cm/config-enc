use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, SystemTime};

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};

// --- Configuration Constants ---
const PUPPETDB_CONF_PATH: &str = "/etc/puppetlabs/puppet/puppetdb.conf";
const BASE_ENV_PATH: &str = "/etc/puppetlabs/code/environments";
const GLOBAL_BASEMODULEPATH: &str = "/etc/puppetlabs/code/modules:/opt/puppetlabs/puppet/modules";
const FACTS_CACHE_PATH: &str = "/opt/puppetlabs/server/data/puppetserver/server_data/facts";
const MAX_FACT_AGE_SECS: u64 = 3600;
const HOSTGROUPS_URL_TEMPLATE: &str = "https://raw.githubusercontent.com/open-cm/hostgroups/refs/heads/{env}/hostgroups.yaml";

#[derive(Debug, Serialize, Deserialize, Clone)]
struct FactRule {
    fact: String,
    operator: Option<String>,
    value: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct Hostgroup {
    name: String,
    facts: Option<HashMap<String, serde_json::Value>>,
    fact_rules: Option<Vec<FactRule>>,
    puppetclasses: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct HostgroupsDoc {
    hostgroups: Vec<Hostgroup>,
}

#[derive(Debug, Serialize)]
struct EncOutput {
    classes: Vec<String>,
    environment: String,
    parameters: HashMap<String, String>,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <hostname>", args[0]);
        process::exit(1);
    }

    let hostname = &args[1];

    // 1. Fetch Facts
    let node_facts = match fetch_node_facts(hostname) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error fetching facts for {}: {}", hostname, e);
            HashMap::new()
        }
    };

    if node_facts.is_empty() {
        eprintln!("No facts found. Returning empty classification.");
        output_yaml(Vec::new(), "production".to_string());
        return;
    }

    // 2. Determine Environment
    let environment = node_facts.get("agent_specified_environment")
        .and_then(|v| v.as_str())
        .or_else(|| node_facts.get("environment").and_then(|v| v.as_str()))
        .unwrap_or("production")
        .to_string();

    // 3. Fetch and Process Hostgroups
    let raw_hgs = fetch_hostgroups(&environment).unwrap_or_default();
    let compiled_hgs = compile_hierarchy(raw_hgs);

    // 4. Resolve Classes
    let mut resolved_classes = resolve_classes(compiled_hgs, &node_facts);

    // 5. Validate on Disk (Optional but standard in your request)
    let module_paths = get_module_paths(&environment);
    resolved_classes = validate_classes(&environment, resolved_classes, module_paths);

    // 6. Final Output
    output_yaml(resolved_classes, environment);
}
fn get_puppetdb_url() -> String {
    let mut base_url = "https://localhost:8081".to_string();
    
    if let Ok(content) = fs::read_to_string(PUPPETDB_CONF_PATH) {
        if let Ok(re) = Regex::new(r"(?i)^\s*server_urls\s*=\s*(.*)$") {
            for line in content.lines() {
                if let Some(cap) = re.captures(line) {
                    let urls_str = cap[1].trim();
                    if let Some(first_url) = urls_str.split(',').next() {
                        base_url = first_url.trim().to_string();
                        break;
                    }
                }
            }
        }
    }
    
    // Ensure no trailing slash before appending path
    let base_url = base_url.trim_end_matches('/');
    format!("{}/pdb/query/v4/facts", base_url)
}

fn fetch_node_facts(hostname: &str) -> Result<HashMap<String, serde_json::Value>, Box<dyn std::error::Error>> {
    let cache_path = Path::new(FACTS_CACHE_PATH).join(format!("{}.json", hostname));
    let mut stale_facts = None;

    // Try Local Cache
    if cache_path.exists() {
        if let Ok(content) = fs::read_to_string(&cache_path) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) {
                let facts = if let Some(values) = json.get("values") {
                    values.as_object().cloned()
                } else if let Some(facts) = json.get("facts") {
                    facts.as_object().cloned()
                } else {
                    json.as_object().cloned()
                };

                if let Some(obj) = facts {
                    let map: HashMap<String, serde_json::Value> = obj.into_iter().collect();
                    if let Ok(metadata) = fs::metadata(&cache_path) {
                        if let Ok(modified) = metadata.modified() {
                            if let Ok(duration) = SystemTime::now().duration_since(modified) {
                                if duration.as_secs() < MAX_FACT_AGE_SECS {
                                    return Ok(map);
                                }
                            }
                        }
                    }
                    stale_facts = Some(map);
                }
            }
        }
    }

    // // Fallback to PuppetDB
    // let client = reqwest::blocking::Client::builder()
    //     .timeout(Duration::from_secs(10))
    //     .danger_accept_invalid_certs(true)
    //     .build()?;
    // 
    // let query = format!("[\"=\", \"certname\", \"{}\"]", hostname);
    // let puppetdb_url = get_puppetdb_url();
    // let result = client.get(&puppetdb_url)
    //     .query(&[("query", query)])
    //     .send()
    //     .and_then(|r| r.json::<Vec<serde_json::Value>>());
    // 
    // match result {
    //     Ok(resp) => {
    //         let mut fact_map = HashMap::new();
    //         for fact in resp {
    //             if let (Some(name), Some(value)) = (fact.get("name"), fact.get("value")) {
    //                 if let Some(name_str) = name.as_str() {
    //                     fact_map.insert(name_str.to_string(), value.clone());
    //                 }
    //             }
    //         }
    //         Ok(fact_map)
    //     },
    //     Err(e) => {
    //         if let Some(stale) = stale_facts {
    //             eprintln!("Warning: PuppetDB connection failed ({}), using stale local cache for {}", e, hostname);
    //             Ok(stale)
    //         } else {
    //             Err(Box::new(e))
    //         }
    //     }
    // }

    if let Some(stale) = stale_facts {
        eprintln!("Warning: Using stale local cache for {} (PuppetDB fallback is disabled)", hostname);
        Ok(stale)
    } else {
        Err(format!("No facts found for {}", hostname).into())
    }
}

fn fetch_hostgroups(env: &str) -> Result<Vec<Hostgroup>, Box<dyn std::error::Error>> {
    let url = HOSTGROUPS_URL_TEMPLATE.replace("{env}", env);
    let client = reqwest::blocking::Client::new();
    let resp = client.get(url).send()?.text()?;
    
    if let Ok(doc) = serde_yaml::from_str::<HostgroupsDoc>(&resp) {
        return Ok(doc.hostgroups);
    }
    
    let hgs: Vec<Hostgroup> = serde_yaml::from_str(&resp)?;
    Ok(hgs)
}

fn compile_hierarchy(raw_hgs: Vec<Hostgroup>) -> Vec<Hostgroup> {
    let hg_map: HashMap<String, Hostgroup> = raw_hgs.into_iter().map(|h| (h.name.clone(), h)).collect();
    let mut compiled = Vec::new();

    for (name, _) in &hg_map {
        let mut cumulative_facts = HashMap::new();
        let mut cumulative_classes = Vec::new();
        let mut seen_classes = HashSet::new();

        let parts: Vec<&str> = name.split('/').collect();
        for i in 1..=parts.len() {
            let parent_name = parts[..i].join("/");
            if let Some(parent) = hg_map.get(&parent_name) {
                if let Some(facts) = &parent.facts {
                    cumulative_facts.extend(facts.clone());
                }
                if let Some(rules) = &parent.fact_rules {
                    for rule in rules {
                        cumulative_facts.insert(rule.fact.clone(), rule.value.clone());
                    }
                }
                if let Some(classes) = &parent.puppetclasses {
                    for cls in classes {
                        if seen_classes.insert(cls.clone()) {
                            cumulative_classes.push(cls.clone());
                        }
                    }
                }
            }
        }

        compiled.push(Hostgroup {
            name: name.clone(),
            facts: Some(cumulative_facts),
            fact_rules: None,
            puppetclasses: Some(cumulative_classes),
        });
    }

    compiled
}

fn resolve_classes(hgs: Vec<Hostgroup>, node_facts: &HashMap<String, serde_json::Value>) -> Vec<String> {
    let mut matched_classes = HashSet::new();

    for hg in hgs {
        let rules = match &hg.facts {
            Some(r) => r,
            None => continue,
        };

        let mut match_all = true;
        for (key, pattern_val) in rules {
            let node_val = match node_facts.get(key) {
                Some(v) => v,
                None => {
                    match_all = false;
                    break;
                }
            };

            let pattern_str = pattern_val.as_str().unwrap_or("");
            let node_str = match node_val.as_str() {
                Some(s) => s.to_string(),
                None => node_val.to_string(),
            };

            // Simple boolean or Regex match
            if pattern_str.to_lowercase() == "true" || pattern_str.to_lowercase() == "false" {
                let expected = pattern_str.to_lowercase() == "true";
                let actual = node_val.as_bool().unwrap_or(false);
                if expected != actual {
                    match_all = false;
                    break;
                }
            } else {
                let re = match Regex::new(pattern_str) {
                    Ok(r) => r,
                    Err(_) => {
                        match_all = false;
                        break;
                    }
                };
                if !re.is_match(&node_str) {
                    match_all = false;
                    break;
                }
            }
        }

        if match_all {
            if let Some(classes) = hg.puppetclasses {
                for cls in classes {
                    matched_classes.insert(cls);
                }
            }
        }
    }

    let mut result: Vec<String> = matched_classes.into_iter().collect();
    result.sort();
    result
}

fn get_module_paths(env: &str) -> Vec<PathBuf> {
    let env_dir = Path::new(BASE_ENV_PATH).join(env);
    let env_conf = env_dir.join("environment.conf");
    
    let mut paths_raw = format!("modules:{}", GLOBAL_BASEMODULEPATH);

    if let Ok(content) = fs::read_to_string(env_conf) {
        let re = Regex::new(r"(?i)^\s*modulepath\s*=\s*(.*)$").unwrap();
        for line in content.lines() {
            if let Some(cap) = re.captures(line) {
                paths_raw = cap[1].trim().to_string();
                break;
            }
        }
    }

    paths_raw = paths_raw.replace("$basemodulepath", GLOBAL_BASEMODULEPATH);
    
    paths_raw.split(':')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| {
            let path = PathBuf::from(p);
            if path.is_absolute() {
                path
            } else {
                env_dir.join(path)
            }
        })
        .collect()
}

fn validate_classes(_env: &str, classes: Vec<String>, search_paths: Vec<PathBuf>) -> Vec<String> {
    // Only run if the base environments path exists (indicates we are on the master)
    if !Path::new(BASE_ENV_PATH).exists() {
        return classes;
    }

    classes.into_iter().filter(|cls| {
        let parts: Vec<&str> = cls.split("::").collect();
        let module_name = parts[0];
        let relative_path = if parts.len() > 1 {
            format!("{}/manifests/{}.pp", module_name, parts[1..].join("/"))
        } else {
            format!("{}/manifests/init.pp", module_name)
        };

        search_paths.iter().any(|base| base.join(&relative_path).exists())
    }).collect()
}

fn output_yaml(classes: Vec<String>, environment: String) {
    let mut parameters = HashMap::new();
    parameters.insert("enc_generated_at".to_string(), Utc::now().timestamp().to_string());

    let output = EncOutput {
        classes,
        environment,
        parameters,
    };

    match serde_yaml::to_string(&output) {
        Ok(yaml) => println!("{}", yaml),
        Err(e) => {
            eprintln!("Error generating YAML: {}", e);
            process::exit(1);
        }
    }
}
