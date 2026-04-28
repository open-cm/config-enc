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
from pypuppetdb import connect

# --- Configuration ---
PUPPETDB_CONF_PATH = "/etc/puppetlabs/puppet/puppetdb.conf"
PUPPETDB_SSL_VERIFY = os.getenv("PUPPETDB_SSL_VERIFY", "False").lower() == "true"
HOSTGROUPS_URL_TEMPLATE = "https://raw.githubusercontent.com/open-cm/hostgroups/refs/heads/{env}/hostgroups.yaml"
BASE_ENV_PATH = "/etc/puppetlabs/code/environments"
# Default Puppet global module path
GLOBAL_BASEMODULEPATH = "/etc/puppetlabs/code/modules:/opt/puppetlabs/puppet/modules"
FACTS_CACHE_PATH = "/opt/puppetlabs/server/data/puppetserver/server_data/facts"
MAX_FACT_AGE_SECONDS = 3600  # 1 hour
HTTP_TIMEOUT = 10  # seconds

# --- Logging Setup ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    stream=sys.stderr
)
logger = logging.getLogger("enc")

def get_puppetdb_config():
    """
    Parses puppetdb.conf to dynamically find the server_urls.
    Returns (host, port) tuple, defaulting to localhost:8081 if not found.
    """
    host = os.getenv("PUPPETDB_HOST", "localhost")
    port = int(os.getenv("PUPPETDB_PORT", "8081"))
    
    if os.path.exists(PUPPETDB_CONF_PATH):
        try:
            with open(PUPPETDB_CONF_PATH, 'r') as f:
                for line in f:
                    match = re.match(r'^\s*server_urls\s*=\s*(.*)$', line, re.IGNORECASE)
                    if match:
                        urls = match.group(1).split(',')
                        if urls:
                            first_url = urls[0].strip()
                            url_match = re.match(r'^https?://([^:]+):(\d+)', first_url)
                            if url_match:
                                host = url_match.group(1)
                                port = int(url_match.group(2))
                            break
        except Exception as e:
            logger.error(f"Failed to read {PUPPETDB_CONF_PATH}: {e}")
            
    return host, port

def fetch_node_facts(hostname: str) -> Dict[str, Any]:
    """
    Retrieves facts for a specific host. 
    Prioritizes local cached files if they are fresh (less than 1 hour old).
    Falls back to PuppetDB if local data is stale or missing.
    """
    local_fact_file = os.path.join(FACTS_CACHE_PATH, f"{hostname}.json")
    stale_facts = None
    
    # 1. Try to load from local cache first
    if os.path.exists(local_fact_file):
        try:
            file_age = time.time() - os.path.getmtime(local_fact_file)
            with open(local_fact_file, 'r') as f:
                data = json.load(f)
                facts = data.get('values') or data.get('facts') or data
                
                if file_age < MAX_FACT_AGE_SECONDS:
                    logger.debug(f"Using fresh local facts for {hostname} (Age: {int(file_age)}s)")
                    return facts
                else:
                    logger.info(f"Local facts for {hostname} are stale ({int(file_age)}s old). Querying PuppetDB...")
                    stale_facts = facts
        except Exception as e:
            logger.warning(f"Failed to read local fact file {local_fact_file}: {e}")

    # # 2. Fallback to PuppetDB
    # try:
    #     host, port = get_puppetdb_config()
    #     pdb = connect(host=host, port=port, ssl_verify=PUPPETDB_SSL_VERIFY)
    #     facts_query = f'["=", "certname", "{hostname}"]'
    #     facts = pdb.facts(query=facts_query)
    #     
    #     fact_dict = {fact.name: fact.value for fact in facts}
    #     if not fact_dict:
    #         logger.warning(f"No facts found in PuppetDB for host: {hostname}")
    #     else:
    #         logger.info(f"Successfully retrieved facts from PuppetDB for {hostname}")
    #         
    #     return fact_dict
    # except Exception as e:
    #     if stale_facts is not None:
    #         logger.warning(f"PuppetDB connection failed ({e}), using stale local cache for {hostname}")
    #         return stale_facts
    #         
    #     logger.error(f"Failed to fetch facts from PuppetDB for {hostname}: {e}")
    #     return {}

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
    """
    url = HOSTGROUPS_URL_TEMPLATE.format(env=environment)
    try:
        response = requests.get(url, timeout=HTTP_TIMEOUT)
        response.raise_for_status()
        data = yaml.safe_load(response.text)
        
        # Handle YAML where the root is a dictionary containing a 'hostgroups' key
        if isinstance(data, dict) and 'hostgroups' in data:
            data = data['hostgroups']
            
        if not isinstance(data, list):
            logger.error(f"Hostgroup data from {url} is not a list")
            return []
        return data
    except requests.RequestException as e:
        logger.error(f"Failed to fetch hostgroups from {url}: {e}")
        return []
    except yaml.YAMLError as e:
        logger.error(f"Failed to parse hostgroup YAML from {url}: {e}")
        return []

def compile_hostgroup_hierarchy(raw_hostgroups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Processes hostgroups to handle inheritance (cumulative facts and classes).
    Assumes hierarchy is defined by '/' in names (e.g., 'web/frontend').
    """
    # Index by name for fast lookup
    hg_map = {item['name']: item for item in raw_hostgroups}
    compiled_groups = []

    for name, item in hg_map.items():
        cumulative_facts = {}
        cumulative_classes = []
        
        # Split hierarchy: 'a/b/c' -> ['a', 'a/b', 'a/b/c']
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
                    # Maintain order but avoid duplicates if necessary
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

            # Handle boolean logic in patterns
            if isinstance(pattern, str) and pattern.lower() in ['true', 'false']:
                expected_bool = pattern.lower() == 'true'
                if bool(node_value) != expected_bool:
                    match_all = False
                    break
            else:
                # Regular expression match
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
    env_dir = os.path.join(BASE_ENV_PATH, environment)
    env_conf_path = os.path.join(env_dir, "environment.conf")
    
    # Default Puppet behavior if no environment.conf exists
    paths_raw = f"modules:{GLOBAL_BASEMODULEPATH}"
    
    if os.path.exists(env_conf_path):
        try:
            with open(env_conf_path, 'r') as f:
                for line in f:
                    # Look for 'modulepath = ...' (case-insensitive, optional spaces)
                    match = re.match(r'^\s*modulepath\s*=\s*(.*)$', line, re.IGNORECASE)
                    if match:
                        paths_raw = match.group(1).strip()
                        break
        except Exception as e:
            logger.error(f"Error reading {env_conf_path}: {e}")

    # Resolve variables like $basemodulepath
    paths_raw = paths_raw.replace("$basemodulepath", GLOBAL_BASEMODULEPATH)
    paths_raw = paths_raw.replace("${basemodulepath}", GLOBAL_BASEMODULEPATH)
    
    # Convert to absolute paths and filter empty strings
    resolved_paths = []
    for path in paths_raw.split(':'):
        path = path.strip()
        if not path:
            continue
        if not os.path.isabs(path):
            # Paths in environment.conf are relative to the environment root
            path = os.path.normpath(os.path.join(env_dir, path))
        resolved_paths.append(path)
        
    return resolved_paths

def validate_class_manifests(environment: str, classes: List[str]) -> List[str]:
    """
    Verifies that the resolved classes actually exist on the Puppet Master by checking the resolved modulepath.
    """
    valid_classes = []
    
    # Dynamically discover search paths for this environment
    search_paths = get_module_paths(environment)
    logger.debug(f"Searching for classes in: {search_paths}")
    
    for cls in classes:
        parts = cls.split('::')
        module_name = parts[0]
        
        if len(parts) > 1:
            # Subclasses: profile::web::server -> profile/manifests/web/server.pp
            relative_path = os.path.join(module_name, "manifests", *parts[1:]) + ".pp"
        else:
            # Main class: apache -> apache/manifests/init.pp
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
        # Fallback if no facts are found (e.g., first run)
        # We might still want to return a basic environment.
        return yaml.dump({"classes": [], "environment": "production"})

    env = determine_environment(facts)
    raw_hgs = fetch_hostgroup_definitions(env)
    compiled_hgs = compile_hostgroup_hierarchy(raw_hgs)
    
    classes = resolve_node_classes(compiled_hgs, facts)
    
    # Optional: Filter by disk existence if running on the Puppet Master
    # Set this check via environment variable or context
    if os.path.exists("/etc/puppetlabs/code/environments"):
        classes = validate_class_manifests(env, classes)
    
    enc_data = {
        "classes": classes,
        "environment": env,
        "parameters": {
            "enc_generated_at": datetime.now().isoformat()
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
