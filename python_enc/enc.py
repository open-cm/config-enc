#!/usr/bin/env python3

import os
import re
import sys
import logging
import yaml
import requests
import time
import json
from datetime import datetime
from typing import Dict, Any, List, Optional
import uuid

RUN_ID = uuid.uuid4().hex[:10]

# --- Logging Setup ---
logger = logging.getLogger("enc")
logger.setLevel(logging.INFO)

def load_config() -> Dict[str, Any]:
    """
    Loads configuration from enc.yaml located in the same directory as this script.
    Falls back to defaults if the file does not exist or fails to parse.
    """
    defaults = {
        "base_env_path": "/etc/puppetlabs/code/environments",
        "global_basemodulepath": "/etc/puppetlabs/code/modules:/opt/puppetlabs/puppet/modules",
        "facts_cache_path": "/opt/puppetlabs/server/data/puppetserver/server_data/facts",
        "max_fact_age_secs": 3600,
        "hostgroups_url_template": "https://raw.githubusercontent.com/open-cm/hostgroups/refs/heads/{env}/hostgroups.yaml",
        "http_timeout": 10
    }
    
    exe_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(exe_dir, "enc.yaml")
    
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r') as f:
                loaded = yaml.safe_load(f)
                if isinstance(loaded, dict):
                    defaults.update(loaded)
        except Exception as e:
            logger.warning(f"Failed to read {config_path}: {e}. Using defaults.")
            
    return defaults

# Global config loaded once
CONFIG = load_config()

# Configure logging
log_file = CONFIG.get("log_file")
if log_file:
    formatter = logging.Formatter(f'%(asctime)s - %(levelname)s - [{RUN_ID}] %(message)s')
    log_dir = os.path.dirname(log_file)
    if log_dir and not os.path.exists(log_dir):
        try:
            os.makedirs(log_dir, exist_ok=True)
        except Exception:
            pass
    try:
        fh = logging.FileHandler(log_file)
        fh.setFormatter(formatter)
        logger.addHandler(fh)
    except Exception:
        pass
else:
    logger.addHandler(logging.NullHandler())

def fetch_node_facts(hostname: str) -> Dict[str, Any]:
    """
    Retrieves facts for a specific host from the local Puppet Server cache. 
    """
    local_fact_file = os.path.join(CONFIG["facts_cache_path"], f"{hostname}.json")
    stale_facts = None
    
    if os.path.exists(local_fact_file):
        try:
            file_age = time.time() - os.path.getmtime(local_fact_file)
            with open(local_fact_file, 'r') as f:
                data = json.load(f)
                facts = data.get('values') or data.get('facts') or data
                
                if file_age < CONFIG["max_fact_age_secs"]:
                    logger.debug(f"Using fresh local facts for {hostname} (Age: {int(file_age)}s)")
                    return facts
                else:
                    logger.info(f"Local facts for {hostname} are stale ({int(file_age)}s old).")
                    stale_facts = facts
        except Exception as e:
            logger.warning(f"Failed to read local fact file {local_fact_file}: {e}")

    if stale_facts is not None:
        logger.warning(f"Using stale local cache for {hostname} (PuppetDB fallback is disabled)")
        return stale_facts
        
    logger.error(f"No facts found for {hostname}")
    return {}

def determine_environment(facts: Dict[str, Any]) -> str:
    """
    Determines the Puppet environment based on node facts.
    """
    return facts.get("agent_specified_environment") or facts.get("environment") or "production"

def fetch_hostgroup_definitions(environment: str) -> List[Dict[str, Any]]:
    """
    Downloads hostgroup definitions from the central repository.
    Caches the file locally and falls back to the cache if the network is unavailable.
    """
    url = CONFIG["hostgroups_url_template"].format(env=environment)
    
    # Define local cache path alongside this executable
    exe_dir = os.path.dirname(os.path.abspath(__file__))
    cache_file = os.path.join(exe_dir, f"hostgroups_{environment}.yaml")
    
    content = ""
    
    try:
        response = requests.get(url, timeout=CONFIG.get("http_timeout", 10))
        response.raise_for_status()
        content = response.text
        
        # Save to cache
        try:
            with open(cache_file, 'w') as f:
                f.write(content)
        except Exception as e:
            logger.warning(f"Failed to write hostgroups cache to {cache_file}: {e}")
            
    except requests.RequestException as e:
        logger.warning(f"Failed to fetch hostgroups from network: {e}")
        
    if not content:
        if os.path.exists(cache_file):
            logger.info("Using locally cached hostgroups file.")
            try:
                with open(cache_file, 'r') as f:
                    content = f.read()
            except Exception as e:
                logger.error(f"Failed to read cached hostgroups: {e}")
                return []
        else:
            logger.error(f"Could not fetch hostgroups and no cache exists for env: {environment}")
            return []
            
    try:
        data = yaml.safe_load(content)
        
        # Handle YAML where the root is a dictionary containing a 'hostgroups' key
        if isinstance(data, dict) and 'hostgroups' in data:
            data = data['hostgroups']
            
        if not isinstance(data, list):
            logger.error(f"Hostgroup data from {url} is not a list")
            return []
        return data
    except yaml.YAMLError as e:
        logger.error(f"Failed to parse hostgroup YAML from {url}: {e}")
        return []

def compile_hostgroup_hierarchy(raw_hostgroups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Processes hostgroups to handle inheritance (cumulative facts and classes).
    Assumes hierarchy is defined by '/' in names (e.g., 'web/frontend').
    """
    hg_map = {item['name']: item for item in raw_hostgroups}
    compiled_groups = []

    for name, item in hg_map.items():
        cumulative_facts = {}
        cumulative_classes = []
        
        parts = name.split('/')
        for i in range(1, len(parts) + 1):
            parent_name = '/'.join(parts[:i])
            parent_item = hg_map.get(parent_name)
            if parent_item:
                if 'facts' in parent_item:
                    cumulative_facts.update(parent_item['facts'])
                if 'fact_rules' in parent_item:
                    for rule in parent_item['fact_rules']:
                        if 'fact' in rule and 'value' in rule:
                            cumulative_facts[rule['fact']] = rule['value']
                if 'puppetclasses' in parent_item:
                    for cls in parent_item['puppetclasses']:
                        if cls not in cumulative_classes:
                            cumulative_classes.append(cls)
        
        compiled_groups.append({
            "name": name,
            "facts": cumulative_facts,
            "puppetclasses": cumulative_classes
        })
    
    return compiled_groups

def resolve_node_classes(processed_hostgroups: List[Dict[str, Any]], node_facts: Dict[str, Any]) -> List[str]:
    """
    Matches node facts against hostgroup rules and returns a list of classes.
    """
    matched_classes = set()
    matched_group_names = []

    for hg in processed_hostgroups:
        rules = hg.get('facts', {})
        if not rules:
            continue

        match_all = True
        for fact_key, pattern in rules.items():
            node_value = node_facts.get(fact_key)
            
            if node_value is None:
                match_all = False
                break

            if isinstance(pattern, str) and pattern.lower() in ['true', 'false']:
                expected_bool = pattern.lower() == 'true'
                if bool(node_value) != expected_bool:
                    match_all = False
                    break
            else:
                if not re.match(str(pattern), str(node_value)):
                    match_all = False
                    break
        
        if match_all:
            logger.debug(f"Node matched hostgroup: {hg['name']}")
            matched_group_names.append(hg['name'])
            matched_classes.update(hg.get('puppetclasses', []))

    if matched_group_names:
        logger.info(f"Matched hostgroups: {', '.join(matched_group_names)}")
    
    return sorted(list(matched_classes))

def get_module_paths(environment: str) -> List[str]:
    """
    Directly parses environment.conf to find the modulepath.
    Falls back to defaults if the file or setting is missing.
    """
    env_dir = os.path.join(CONFIG["base_env_path"], environment)
    env_conf_path = os.path.join(env_dir, "environment.conf")
    
    paths_raw = f"modules:{CONFIG['global_basemodulepath']}"
    
    if os.path.exists(env_conf_path):
        try:
            with open(env_conf_path, 'r') as f:
                for line in f:
                    match = re.match(r'^\s*modulepath\s*=\s*(.*)$', line, re.IGNORECASE)
                    if match:
                        paths_raw = match.group(1).strip()
                        break
        except Exception as e:
            logger.error(f"Error reading {env_conf_path}: {e}")

    paths_raw = paths_raw.replace("$basemodulepath", CONFIG["global_basemodulepath"])
    paths_raw = paths_raw.replace("${basemodulepath}", CONFIG["global_basemodulepath"])
    
    resolved_paths = []
    for path in paths_raw.split(':'):
        path = path.strip()
        if not path:
            continue
        if not os.path.isabs(path):
            path = os.path.normpath(os.path.join(env_dir, path))
        resolved_paths.append(path)
        
    return resolved_paths

def validate_class_manifests(environment: str, classes: List[str]) -> List[str]:
    """
    Verifies that the resolved classes actually exist on the Puppet Master by checking the resolved modulepath.
    """
    valid_classes = []
    search_paths = get_module_paths(environment)
    logger.debug(f"Searching for classes in: {search_paths}")
    
    for cls in classes:
        parts = cls.split('::')
        module_name = parts[0]
        
        if len(parts) > 1:
            relative_path = os.path.join(module_name, "manifests", *parts[1:]) + ".pp"
        else:
            relative_path = os.path.join(module_name, "manifests", "init.pp")
            
        found = False
        for base_path in search_paths:
            full_path = os.path.join(base_path, relative_path)
            if os.path.exists(full_path):
                valid_classes.append(cls)
                found = True
                break
        
        if not found:
            logger.warning(
                f"Class {cls} resolved but manifest not found in modulepath for environment '{environment}'"
            )
            
    return valid_classes

def generate_enc_config(hostname: str) -> str:
    """
    Main orchestration logic to generate the ENC YAML.
    """
    facts = fetch_node_facts(hostname)
    if not facts:
        return yaml.dump({"classes": [], "environment": "production"})

    env = determine_environment(facts)
    raw_hgs = fetch_hostgroup_definitions(env)
    compiled_hgs = compile_hostgroup_hierarchy(raw_hgs)
    
    classes = resolve_node_classes(compiled_hgs, facts)
    
    if os.path.exists(CONFIG["base_env_path"]):
        classes = validate_class_manifests(env, classes)
    
    enc_data = {
        "classes": classes,
        "environment": env,
        "parameters": {
            # "enc_generated_at": str(int(time.time()))
        }
    }
    
    return yaml.dump(enc_data, default_flow_style=False)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <hostname>")
        sys.exit(1)
    
    target_host = sys.argv[1]
    try:
        print(generate_enc_config(target_host))
    except Exception as exc:
        logger.critical(f"Unhandled exception in ENC: {exc}")
        sys.exit(1)
