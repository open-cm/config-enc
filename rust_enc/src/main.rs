use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, SystemTime};
use std::sync::OnceLock;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};

static RUN_ID: OnceLock<String> = OnceLock::new();
static LOG_FILE: OnceLock<Option<String>> = OnceLock::new();

macro_rules! log_info {
    ($($arg:tt)*) => { log_msg("INFO", &format!($($arg)*)) }
}
macro_rules! log_warn {
    ($($arg:tt)*) => { log_msg("WARNING", &format!($($arg)*)) }
}
macro_rules! log_error {
    ($($arg:tt)*) => { log_msg("ERROR", &format!($($arg)*)) }
}

fn log_msg(level: &str, msg: &str) {
    if let Some(Some(log_file)) = LOG_FILE.get() {
        let run_id = RUN_ID.get().map(|s| s.as_str()).unwrap_or("UNKNOWN");
        let timestamp = Utc::now().format("%Y-%m-%d %H:%M:%S,%3f");
        let formatted = format!("{} - {} - [{}] {}\n", timestamp, level, run_id, msg);
        
        if let Some(dir) = Path::new(log_file).parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(log_file) {
            use std::io::Write;
            let _ = file.write_all(formatted.as_bytes());
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct EncConfig {
    pub base_env_path: String,
    pub global_basemodulepath: String,
    pub facts_cache_path: String,
    pub max_fact_age_secs: u64,
    pub hostgroups_url_template: String,
    pub log_file: Option<String>,
}

impl Default for EncConfig {
    fn default() -> Self {
        Self {
            base_env_path: "/etc/puppetlabs/code/environments".to_string(),
            global_basemodulepath: "/etc/puppetlabs/code/modules:/opt/puppetlabs/puppet/modules".to_string(),
            facts_cache_path: "/opt/puppetlabs/server/data/puppetserver/server_data/facts".to_string(),
            max_fact_age_secs: 3600,
            hostgroups_url_template: "https://raw.githubusercontent.com/open-cm/hostgroups/refs/heads/{env}/hostgroups.yaml".to_string(),
            log_file: None,
        }
    }
}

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

fn load_config() -> EncConfig {
    let exe_path = env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    let exe_dir = exe_path.parent().unwrap_or(Path::new("."));
    let config_path = exe_dir.join("enc.yaml");
    
    if config_path.exists() {
        if let Ok(content) = fs::read_to_string(&config_path) {
            if let Ok(config) = serde_yaml::from_str::<EncConfig>(&content) {
                return config;
            } else {
                log_warn!("Failed to parse {}, using default configuration.", config_path.display());
            }
        }
    }
    EncConfig::default()
}

fn main() {
    let mut hasher = DefaultHasher::new();
    SystemTime::now().hash(&mut hasher);
    let id = format!("{:016x}", hasher.finish());
    let short_id = id.chars().take(10).collect::<String>();
    let _ = RUN_ID.set(short_id);

    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        log_error!("Usage: {} <hostname>", args[0]);
        process::exit(1);
    }

    let hostname = &args[1];
    let config = load_config();
    let _ = LOG_FILE.set(config.log_file.clone());

    log_info!("Starting ENC run for hostname: {}", hostname);

    // 1. Fetch Facts
    let node_facts = match fetch_node_facts(hostname, &config) {
        Ok(f) => f,
        Err(e) => {
            log_error!("Error fetching facts for {}: {}", hostname, e);
            HashMap::new()
        }
    };

    if node_facts.is_empty() {
        log_error!("No facts found. Returning empty classification.");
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
    let raw_hgs = fetch_hostgroups(&environment, &config).unwrap_or_default();
    let compiled_hgs = compile_hierarchy(raw_hgs);

    // 4. Resolve Classes
    let mut resolved_classes = resolve_classes(compiled_hgs, &node_facts);

    // 5. Validate on Disk
    let module_paths = get_module_paths(&environment, &config);
    resolved_classes = validate_classes(&environment, resolved_classes, module_paths, &config);

    log_info!("Completed ENC run successfully. Found {} classes.", resolved_classes.len());

    // 6. Final Output
    output_yaml(resolved_classes, environment);
}

fn fetch_node_facts(hostname: &str, config: &EncConfig) -> Result<HashMap<String, serde_json::Value>, Box<dyn std::error::Error>> {
    let cache_path = Path::new(&config.facts_cache_path).join(format!("{}.json", hostname));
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
                                if duration.as_secs() < config.max_fact_age_secs {
                                    log_info!("Using fresh local facts for {} (Age: {}s)", hostname, duration.as_secs());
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

    if let Some(stale) = stale_facts {
        log_warn!("Using stale local cache for {} (PuppetDB fallback is disabled)", hostname);
        Ok(stale)
    } else {
        Err(format!("No facts found for {}", hostname).into())
    }
}

fn fetch_hostgroups(env: &str, config: &EncConfig) -> Result<Vec<Hostgroup>, Box<dyn std::error::Error>> {
    let url = config.hostgroups_url_template.replace("{env}", env);
    
    // Define local cache path alongside the executable
    let exe_path = env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    let exe_dir = exe_path.parent().unwrap_or(Path::new("."));
    let cache_file = exe_dir.join(format!("hostgroups_{}.yaml", env));

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
        
    let mut content = String::new();
    
    match client.get(&url).send() {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(text) = resp.text() {
                content = text;
                // Cache the newly downloaded file
                if let Err(e) = fs::write(&cache_file, &content) {
                    log_warn!("Failed to write hostgroups cache to {}: {}", cache_file.display(), e);
                }
            }
        },
        Ok(resp) => {
            log_warn!("Failed to fetch hostgroups from network (HTTP {}).", resp.status());
        },
        Err(e) => {
            log_warn!("Network error fetching hostgroups: {}", e);
        }
    }
    
    // If we failed to get it from the network, try the cache
    if content.is_empty() {
        if cache_file.exists() {
            log_info!("Using locally cached hostgroups file.");
            content = fs::read_to_string(&cache_file)?;
        } else {
            return Err(format!("Could not fetch hostgroups and no cache exists for env: {}", env).into());
        }
    }

    if let Ok(doc) = serde_yaml::from_str::<HostgroupsDoc>(&content) {
        return Ok(doc.hostgroups);
    }
    
    let hgs: Vec<Hostgroup> = serde_yaml::from_str(&content)?;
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
    let mut matched_groups = Vec::new();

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
            log_info!("Node matched hostgroup: {}", hg.name);
            matched_groups.push(hg.name.clone());
            if let Some(classes) = hg.puppetclasses {
                for cls in classes {
                    matched_classes.insert(cls);
                }
            }
        }
    }
    
    if !matched_groups.is_empty() {
        log_info!("Matched hostgroups: {}", matched_groups.join(", "));
    }

    let mut result: Vec<String> = matched_classes.into_iter().collect();
    result.sort();
    result
}

fn get_module_paths(env: &str, config: &EncConfig) -> Vec<PathBuf> {
    let env_dir = Path::new(&config.base_env_path).join(env);
    let env_conf = env_dir.join("environment.conf");
    
    let mut paths_raw = format!("modules:{}", config.global_basemodulepath);

    if let Ok(content) = fs::read_to_string(env_conf) {
        let re = Regex::new(r"(?i)^\s*modulepath\s*=\s*(.*)$").unwrap();
        for line in content.lines() {
            if let Some(cap) = re.captures(line) {
                paths_raw = cap[1].trim().to_string();
                break;
            }
        }
    }

    paths_raw = paths_raw.replace("$basemodulepath", &config.global_basemodulepath);
    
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

fn validate_classes(_env: &str, classes: Vec<String>, search_paths: Vec<PathBuf>, config: &EncConfig) -> Vec<String> {
    if !Path::new(&config.base_env_path).exists() {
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

        let found = search_paths.iter().any(|base| base.join(&relative_path).exists());
        if !found {
            log_warn!("Class {} resolved but manifest not found in modulepath for environment '{}'", cls, _env);
        }
        found
    }).collect()
}

fn output_yaml(classes: Vec<String>, environment: String) {
    let mut parameters = HashMap::new();
    // parameters.insert("enc_generated_at".to_string(), Utc::now().timestamp().to_string());

    let output = EncOutput {
        classes,
        environment,
        parameters,
    };

    match serde_yaml::to_string(&output) {
        Ok(yaml) => println!("{}", yaml),
        Err(e) => {
            log_error!("Error generating YAML: {}", e);
            process::exit(1);
        }
    }
}
