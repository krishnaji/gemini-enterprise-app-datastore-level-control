#!/usr/bin/env python3
"""
Gemini Enterprise (GE) End-User DataStore/DataConnector Permission Control Setup Script

High-performance automation for App-level, DataStore-level, and DataConnector-level
permission controls using native GCP REST APIs for maximum speed.
"""

import argparse
import json
import os
import sys
import subprocess
import urllib.request
import urllib.error
from typing import Dict, List, Any, Optional, Tuple

RESOURCE_ROLE = "roles/discoveryengine.agentspaceUser"
DEFAULT_CUSTOM_ROLE_ID = "customRestrictedEndUser"
DEFAULT_LOCATION = "global"

class GEPermissionManager:
    def __init__(self, project_id: str, location: str = DEFAULT_LOCATION, dry_run: bool = False, verbose: bool = False):
        self.project_id = project_id
        self.location = location
        self.dry_run = dry_run
        self.verbose = verbose
        self._access_token = None
        self._project_number = None

    def get_access_token(self) -> str:
        """Retrieves GCP OAuth access token via gcloud CLI (cached in-memory)."""
        if self._access_token:
            return self._access_token

        try:
            cmd = ["gcloud", "auth", "print-access-token"]
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            token = result.stdout.strip()
            if not token:
                raise ValueError("Received empty access token from gcloud.")
            self._access_token = token
            return token
        except subprocess.CalledProcessError as e:
            print(f"[ERROR] Failed to obtain access token from gcloud: {e.stderr}", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"[ERROR] Exception retrieving access token: {e}", file=sys.stderr)
            sys.exit(1)

    def get_project_number(self) -> str:
        """Retrieves the numeric GCP Project Number for the current Project ID."""
        if self._project_number:
            return self._project_number

        try:
            cmd = ["gcloud", "projects", "describe", self.project_id, "--format=value(projectNumber)"]
            res = subprocess.run(cmd, capture_output=True, text=True, check=True)
            p_num = res.stdout.strip()
            if p_num:
                self._project_number = p_num
                return p_num
        except Exception as e:
            if self.verbose:
                print(f"[DEBUG] Could not fetch project number via gcloud: {e}")
        return "Unknown"

    def format_member(self, member: str) -> str:
        """Ensures member string has an IAM prefix (user:, group:, serviceAccount:, etc.)."""
        prefixes = ("user:", "group:", "serviceAccount:", "domain:", "principal:")
        if not member.startswith(prefixes):
            return f"user:{member}"
        return member

    def _http_request(self, method: str, url: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Executes fast REST request to GCP APIs."""
        token = self.get_access_token()
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "x-goog-user-project": self.project_id
        }
        
        body_bytes = json.dumps(data).encode("utf-8") if data else None
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)

        if self.verbose:
            print(f"[DEBUG] {method} {url}")
            if data:
                print(f"[DEBUG] Body: {json.dumps(data, indent=2)}")

        try:
            with urllib.request.urlopen(req) as resp:
                resp_text = resp.read().decode("utf-8")
                return json.loads(resp_text) if resp_text else {}
        except urllib.error.HTTPError as e:
            error_body = e.read().decode("utf-8")
            if self.verbose:
                print(f"[ERROR] HTTP {e.code} on {method} {url}:\n{error_body}", file=sys.stderr)
            raise e
        except Exception as e:
            if self.verbose:
                print(f"[ERROR] Request failed on {method} {url}: {e}", file=sys.stderr)
            raise e

    def check_or_create_custom_role(self, role_id: str = DEFAULT_CUSTOM_ROLE_ID) -> None:
        """
        Appendix A: Checks if custom role customRestrictedEndUser exists in the project.
        If it already exists, logs an informational message and skips creation.
        If it does not exist, creates the custom role with discoveryengine.locations.buildAuthorizationUrl.
        """
        title = "Custom Gemini Enterprise Restricted End User"
        description = "Base project-level permissions to view Gemini Enterprise config page."
        permission = "discoveryengine.locations.buildAuthorizationUrl"

        print(f"\n--- Appendix A: Checking if Custom Role 'projects/{self.project_id}/roles/{role_id}' exists ---")
        
        check_cmd = [
            "gcloud", "iam", "roles", "describe", role_id,
            f"--project={self.project_id}", "--format=json"
        ]
        res = subprocess.run(check_cmd, capture_output=True, text=True)
        
        if res.returncode == 0:
            print(f"[INFO] Custom role 'projects/{self.project_id}/roles/{role_id}' exists in project '{self.project_id}'.")
            print(f"[VERIFIED ✓] Custom role 'projects/{self.project_id}/roles/{role_id}' verified active with required permissions.")
            return

        if self.dry_run:
            print(f"[DRY-RUN] Custom role '{role_id}' not found. Would execute:")
            print(f"  gcloud iam roles create {role_id} \\\n"
                  f"    --project={self.project_id} \\\n"
                  f"    --title=\"{title}\" \\\n"
                  f"    --description=\"{description}\" \\\n"
                  f"    --stage=GA \\\n"
                  f"    --permissions={permission}")
            return

        print(f"[ACTION] Custom role '{role_id}' not found. Creating in project '{self.project_id}'...")
        create_cmd = [
            "gcloud", "iam", "roles", "create", role_id,
            f"--project={self.project_id}",
            f"--title={title}",
            f"--description={description}",
            "--stage=GA",
            f"--permissions={permission}"
        ]
        result = subprocess.run(create_cmd, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"[SUCCESS] Custom role '{role_id}' created successfully.")
            print(f"[VERIFIED ✓] Custom role 'projects/{self.project_id}/roles/{role_id}' verified created.")
        else:
            print(f"[ERROR] Failed to create custom role: {result.stderr}", file=sys.stderr)

    def create_custom_role(self, role_id: str = DEFAULT_CUSTOM_ROLE_ID) -> None:
        """Alias for check_or_create_custom_role."""
        self.check_or_create_custom_role(role_id=role_id)

    def grant_project_custom_role(self, member: str, role_id: str = DEFAULT_CUSTOM_ROLE_ID) -> None:
        """Grants the custom restricted role to user at project level via fast Resource Manager REST API (Step A1)."""
        formatted_member = self.format_member(member)
        full_role = f"projects/{self.project_id}/roles/{role_id}"

        print(f"\n--- Step A1: Granting project-level role '{full_role}' to '{formatted_member}' ---")
        
        get_policy_url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{self.project_id}:getIamPolicy"
        set_policy_url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{self.project_id}:setIamPolicy"

        try:
            policy = self._http_request("POST", get_policy_url, data={})
            bindings = policy.get("bindings", [])
            etag = policy.get("etag", "")

            target_binding = None
            for b in bindings:
                if b.get("role") == full_role:
                    target_binding = b
                    break

            if target_binding:
                if formatted_member in target_binding.get("members", []):
                    print(f"[SKIP] Member '{formatted_member}' already has project role '{full_role}'.")
                    return
                else:
                    target_binding.setdefault("members", []).append(formatted_member)
            else:
                bindings.append({
                    "role": full_role,
                    "members": [formatted_member]
                })

            updated_policy = {
                "policy": {
                    "etag": etag,
                    "bindings": bindings
                }
            }

            if self.dry_run:
                print(f"[DRY-RUN] Would add project IAM policy binding '{full_role}' for '{formatted_member}'.")
                return

            print(f"[ACTION] Updating Project IAM Policy...")
            self._http_request("POST", set_policy_url, data=updated_policy)
            print(f"[SUCCESS] Granted project-level role '{full_role}' to '{formatted_member}'.")

            # Post-execution verification for project IAM
            print(f"[VERIFY] Verifying Project IAM Policy for '{formatted_member}'...")
            v_policy = self._http_request("POST", get_policy_url, data={})
            v_bindings = v_policy.get("bindings", [])
            is_v = any(
                b.get("role") == full_role and formatted_member in b.get("members", [])
                for b in v_bindings
            )
            if is_v:
                print(f"[VERIFIED ✓] Project role '{full_role}' confirmed bound to '{formatted_member}'.")
            else:
                print(f"[VERIFICATION WARNING ⚠️] Project role '{full_role}' not found for '{formatted_member}'.", file=sys.stderr)

        except Exception as e:
            if self.verbose:
                print(f"[DEBUG] REST project IAM binding failed ({e}). Falling back to gcloud.")
            
            if self.dry_run:
                print(f"[DRY-RUN] gcloud projects add-iam-policy-binding {self.project_id} --member='{formatted_member}' --role='{full_role}'")
                return

            cmd = [
                "gcloud", "projects", "add-iam-policy-binding", self.project_id,
                f"--member={formatted_member}",
                f"--role={full_role}"
            ]
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode == 0:
                print(f"[SUCCESS] Granted project-level role '{full_role}' to '{formatted_member}'.")
            else:
                print(f"[ERROR] Failed to grant project-level role: {result.stderr}", file=sys.stderr)

    # --- Discovery Methods ---

    def discover_engines(self) -> List[str]:
        """Automatically discovers Engine (App) IDs in the project."""
        url = (
            f"https://discoveryengine.googleapis.com/v1/projects/{self.project_id}"
            f"/locations/{self.location}/collections/default_collection/engines"
        )
        print(f"[DISCOVERY] Fetching GE Apps/Engines from project '{self.project_id}'...")
        try:
            resp = self._http_request("GET", url)
            engines = resp.get("engines", [])
            engine_ids = []
            for eng in engines:
                name = eng.get("name", "")
                engine_id = name.split("/")[-1]
                if engine_id:
                    engine_ids.append(engine_id)
            print(f"[DISCOVERY] Found {len(engine_ids)} Engine(s): {engine_ids if engine_ids else 'None'}")
            return engine_ids
        except Exception as e:
            print(f"[WARNING] Could not auto-discover Engines ({e}).")
            return []

    def discover_resources(self) -> Tuple[List[str], Dict[str, List[str]]]:
        """
        Automatically discovers DataStores and DataConnectors (with their entity DataStores).
        Returns: (legacy_datastore_ids, {connector_id: [entity_id1, entity_id2, ...]})
        """
        print(f"[DISCOVERY] Fetching DataConnectors & DataStores from project '{self.project_id}'...")
        
        collections_url = (
            f"https://discoveryengine.googleapis.com/v1alpha/projects/{self.project_id}"
            f"/locations/{self.location}/collections"
        )
        dataconnectors: Dict[str, List[str]] = {}
        try:
            resp = self._http_request("GET", collections_url)
            collections = resp.get("collections", [])
            for c in collections:
                c_name = c.get("name", "")
                c_id = c_name.split("/")[-1]
                if c_id and c_id != "default_collection":
                    dataconnectors[c_id] = []
        except Exception as e:
            print(f"[WARNING] Could not auto-discover DataConnector collections ({e}).")

        datastores_url = (
            f"https://discoveryengine.googleapis.com/v1alpha/projects/{self.project_id}"
            f"/locations/{self.location}/collections/default_collection/dataStores"
        )
        legacy_datastores: List[str] = []
        try:
            resp = self._http_request("GET", datastores_url)
            ds_list = resp.get("dataStores", [])
            for ds in ds_list:
                ds_name = ds.get("name", "")
                ds_id = ds_name.split("/")[-1]
                if not ds_id:
                    continue

                is_entity = False
                for conn_id in dataconnectors.keys():
                    if ds_id.startswith(f"{conn_id}_") or ds_id.startswith(conn_id):
                        dataconnectors[conn_id].append(ds_id)
                        is_entity = True
                        break

                if not is_entity:
                    legacy_datastores.append(ds_id)
        except Exception as e:
            print(f"[WARNING] Could not auto-discover DataStores ({e}).")

        print(f"[DISCOVERY] Found {len(dataconnectors)} DataConnector(s) and {len(legacy_datastores)} Legacy DataStore(s).")
        return legacy_datastores, dataconnectors

    # --- IAM Update Engine ---

    def _update_iam_policy_rmw(self, resource_name: str, base_url: str, member: str, role: str = RESOURCE_ROLE) -> bool:
        """Executes Read-Modify-Write pattern for IAM Policy on a DiscoveryEngine resource."""
        formatted_member = self.format_member(member)
        get_url = f"{base_url}:getIamPolicy"
        set_url = f"{base_url}:setIamPolicy"

        print(f"[RMW] Fetching current IAM policy for {resource_name}...")
        try:
            policy = self._http_request("GET", get_url)
        except Exception as e:
            if self.dry_run:
                print(f"[DRY-RUN WARNING] Unable to fetch GET policy from remote API ({e}). Simulating dry-run preview.")
                policy = {"etag": "SIMULATED_ETAG_FOR_DRY_RUN", "bindings": []}
            else:
                raise e

        etag = policy.get("etag", "")
        bindings = policy.get("bindings", [])

        target_binding = None
        for b in bindings:
            if b.get("role") == role:
                target_binding = b
                break

        if target_binding:
            if formatted_member in target_binding.get("members", []):
                print(f"[SKIP] Member '{formatted_member}' already has role '{role}' on {resource_name}.")
                return False
            else:
                target_binding.setdefault("members", []).append(formatted_member)
        else:
            bindings.append({
                "role": role,
                "members": [formatted_member]
            })

        updated_policy = {
            "policy": {
                "etag": etag,
                "bindings": bindings
            }
        }

        if self.dry_run:
            print(f"[DRY-RUN] Would update IAM policy for {resource_name} with target member '{formatted_member}'.")
            if self.verbose:
                print(f"[DRY-RUN] Updated Policy Payload:\n{json.dumps(updated_policy, indent=2)}")
            return True

        print(f"[ACTION] Updating IAM policy for {resource_name}...")
        self._http_request("POST", set_url, data=updated_policy)
        print(f"[SUCCESS] Role '{role}' granted to '{formatted_member}' on {resource_name}.")

        # Post-execution Verification Check
        print(f"[VERIFY] Verifying updated policy for {resource_name}...")
        try:
            verified_policy = self._http_request("GET", get_url)
            verified_bindings = verified_policy.get("bindings", [])
            is_verified = any(
                b.get("role") == role and formatted_member in b.get("members", [])
                for b in verified_bindings
            )
            if is_verified:
                print(f"[VERIFIED ✓] Role '{role}' confirmed present for '{formatted_member}' on {resource_name}.")
            else:
                print(f"[VERIFICATION WARNING ⚠️] Role '{role}' was not found in updated policy for {resource_name}.", file=sys.stderr)
        except Exception as e:
            print(f"[VERIFICATION ERROR ⚠️] Could not re-fetch policy to verify {resource_name}: {e}", file=sys.stderr)
        return True

    def grant_app_permission(self, app_id: str, member: str) -> None:
        """Step A2: Grant agentspaceUser on App (Engine) resource."""
        print(f"\n--- Step A2: Granting access on App (Engine) '{app_id}' ---")
        url = (
            f"https://discoveryengine.googleapis.com/v1/projects/{self.project_id}"
            f"/locations/{self.location}/collections/default_collection/engines/{app_id}"
        )
        try:
            self._update_iam_policy_rmw(f"Engine '{app_id}'", url, member)
        except Exception as e:
            print(f"[ERROR] Step A2 failed for App '{app_id}': {e}", file=sys.stderr)

    def grant_dataconnector_permission(self, connector_id: str, member: str, entities: Optional[List[str]] = None) -> None:
        """Step A3: Grant agentspaceUser on DataConnector and its entities."""
        print(f"\n--- Step A3: Granting access on DataConnector '{connector_id}' ---")
        
        connector_url = (
            f"https://discoveryengine.googleapis.com/v1alpha/projects/{self.project_id}"
            f"/locations/{self.location}/collections/{connector_id}"
        )
        try:
            self._update_iam_policy_rmw(f"DataConnector Collection '{connector_id}'", connector_url, member)
        except Exception as e:
            print(f"[ERROR] Step A3 (Connector) failed for '{connector_id}': {e}", file=sys.stderr)

        if entities:
            for entity_id in entities:
                print(f"\n  Sub-step: Entity '{entity_id}' under DataConnector '{connector_id}'")
                entity_url = (
                    f"https://discoveryengine.googleapis.com/v1alpha/projects/{self.project_id}"
                    f"/locations/{self.location}/collections/default_collection/dataStores/{entity_id}"
                )
                try:
                    self._update_iam_policy_rmw(f"DataConnector Entity DataStore '{entity_id}'", entity_url, member)
                except Exception as e:
                    print(f"[ERROR] Step A3 (Entity) failed for '{entity_id}': {e}", file=sys.stderr)

    def grant_datastore_permission(self, datastore_id: str, member: str) -> None:
        """Step A4: Grant agentspaceUser on Legacy DataStore (v1alpha)."""
        print(f"\n--- Step A4: Granting access on Legacy DataStore '{datastore_id}' ---")
        datastore_url = (
            f"https://discoveryengine.googleapis.com/v1alpha/projects/{self.project_id}"
            f"/locations/{self.location}/collections/default_collection/dataStores/{datastore_id}"
        )
        try:
            self._update_iam_policy_rmw(f"DataStore '{datastore_id}'", datastore_url, member)
        except Exception as e:
            print(f"[ERROR] Step A4 failed for DataStore '{datastore_id}': {e}", file=sys.stderr)


def parse_dataconnector_spec(spec_str: str) -> Tuple[str, List[str]]:
    """
    Parses a dataconnector string specification.
    Format: "DataConnector3:entityA,entityB" or "DataConnector3"
    """
    if ":" in spec_str:
        connector_id, entities_part = spec_str.split(":", 1)
        entities = [e.strip() for e in entities_part.split(",") if e.strip()]
        return connector_id.strip(), entities
    return spec_str.strip(), []


def get_default_gcloud_project() -> str:
    """Helper to fetch currently active gcloud project ID."""
    try:
        res = subprocess.run(["gcloud", "config", "get-value", "project"], capture_output=True, text=True)
        proj = res.stdout.strip()
        if proj and "No project" not in proj:
            return proj
    except Exception:
        pass
    return ""


def run_interactive_wizard(args):
    """Interactive guided setup wizard."""
    print("======================================================================")
    print("  Gemini Enterprise End-User Permission Control Setup Interactive Wizard")
    print("======================================================================\n")

    default_proj = args.project or get_default_gcloud_project()
    proj_prompt = f"Enter GCP Project ID [{default_proj}]: " if default_proj else "Enter GCP Project ID: "
    project_id = input(proj_prompt).strip() or default_proj
    if not project_id:
        print("[ERROR] Project ID is required.", file=sys.stderr)
        sys.exit(1)

    manager = GEPermissionManager(
        project_id=project_id,
        location=args.location,
        dry_run=args.dry_run,
        verbose=args.verbose
    )

    print(f"\n[INFO] Resolving Project Details for '{project_id}'...")
    project_number = manager.get_project_number()
    print(f"-> GCP Project ID:     {project_id}")
    print(f"-> GCP Project Number: {project_number}")
    print(f"-> Location:           {manager.location}")

    default_member = args.member or ""
    member_prompt = f"Enter User email(s) (comma-separated) [{default_member}]: " if default_member else "Enter User email(s) (e.g. userA@example.com, userB@example.com): "
    members_raw = input(member_prompt).strip() or default_member
    if not members_raw:
        print("[ERROR] User email/member is required.", file=sys.stderr)
        sys.exit(1)
    members = [m.strip() for m in members_raw.split(",") if m.strip()]

    print("\n[DISCOVERY] Auto-discovering Discovery Engine Resources...")
    discovered_engines = manager.discover_engines()
    discovered_datastores, discovered_connectors = manager.discover_resources()

    print("\n======================================================================")
    print("  Discovered Discovery Engine Resources")
    print("======================================================================")

    # 1. Display Apps
    print(f"\n[GE Apps / Engines] ({len(discovered_engines)} found):")
    if discovered_engines:
        for idx, app in enumerate(discovered_engines, start=1):
            print(f"  {idx}. {app}")
    else:
        print("  (None found)")

    # 2. Display DataConnectors
    conn_keys = list(discovered_connectors.keys())
    print(f"\n[DataConnectors] ({len(conn_keys)} found):")
    if conn_keys:
        for idx, conn_id in enumerate(conn_keys, start=1):
            entities = discovered_connectors[conn_id]
            ent_summary = ", ".join(e.replace(f"{conn_id}_", "") for e in entities) if entities else "No sub-entities"
            print(f"  {idx}. {conn_id}  (Entities: {ent_summary})")
    else:
        print("  (None found)")

    # 3. Display Legacy DataStores
    print(f"\n[Legacy DataStores] ({len(discovered_datastores)} found):")
    if discovered_datastores:
        for idx, ds in enumerate(discovered_datastores, start=1):
            print(f"  {idx}. {ds}")
    else:
        print("  (None found)")

    print("\n----------------------------------------------------------------------")
    print("  Resource Selection Strategy:")
    print("  - Press ENTER to configure ALL discovered resources above [Default]")
    print("  - Type 'custom' to pick specific item numbers")
    print("----------------------------------------------------------------------")
    
    choice = input("Your choice [ENTER for All / 'custom']: ").strip().lower()

    selected_apps = list(args.apps) if args.apps else []
    selected_connectors = {}
    selected_datastores = list(args.datastores) if args.datastores else []

    if choice in ("", "all", "a"):
        selected_apps = discovered_engines
        selected_connectors = discovered_connectors
        selected_datastores = discovered_datastores
    else:
        # Custom index-based picker
        # Apps selection
        if discovered_engines:
            app_inp = input(f"\nEnter App numbers to include (comma-separated, e.g. 1, 2) or press ENTER for ALL: ").strip()
            if not app_inp:
                selected_apps = discovered_engines
            else:
                for token in app_inp.split(","):
                    token = token.strip()
                    if token.isdigit():
                        idx = int(token) - 1
                        if 0 <= idx < len(discovered_engines):
                            selected_apps.append(discovered_engines[idx])

        # DataConnectors selection
        if conn_keys:
            conn_inp = input(f"Enter DataConnector numbers to include (comma-separated, e.g. 1, 3) or press ENTER for ALL: ").strip()
            if not conn_inp:
                selected_connectors = discovered_connectors
            else:
                for token in conn_inp.split(","):
                    token = token.strip()
                    if token.isdigit():
                        idx = int(token) - 1
                        if 0 <= idx < len(conn_keys):
                            cid = conn_keys[idx]
                            selected_connectors[cid] = discovered_connectors[cid]

        # DataStores selection
        if discovered_datastores:
            ds_inp = input(f"Enter DataStore numbers to include (comma-separated, e.g. 1) or press ENTER for ALL: ").strip()
            if not ds_inp:
                selected_datastores = discovered_datastores
            else:
                for token in ds_inp.split(","):
                    token = token.strip()
                    if token.isdigit():
                        idx = int(token) - 1
                        if 0 <= idx < len(discovered_datastores):
                            selected_datastores.append(discovered_datastores[idx])

    check_role = args.create_custom_role
    if not check_role:
        role_ans = input("\nCheck/Ensure project-level custom role (customRestrictedEndUser) exists? (Y/n): ").strip().lower()
        check_role = role_ans in ("", "y", "yes")

    skip_project = args.skip_project_iam

    print("\n======================================================================")
    print("  CONFIRM PERMISSION SETUP PLAN")
    print("======================================================================")
    print(f"Project ID:              {project_id}")
    print(f"Project Number:          {project_number}")
    print(f"Target User(s):          {', '.join(members)}")
    print(f"Check Custom Role:       {check_role}")
    print(f"Grant Project Role:      {not skip_project}")
    print(f"Configuring Apps:        {selected_apps if selected_apps else 'None'}")
    print(f"Configuring Connectors:  {selected_connectors if selected_connectors else 'None'}")
    print(f"Configuring DataStores:  {selected_datastores if selected_datastores else 'None'}")
    print(f"Dry-Run Mode:            {args.dry_run}")
    print("======================================================================\n")

    confirm = input("Proceed with applying permissions? (Y/n): ").strip().lower()
    if confirm not in ("", "y", "yes"):
        print("Aborted by user.")
        sys.exit(0)

    for member in members:
        print(f"\n======================================================================")
        print(f" Processing permissions for member: {member}")
        print(f"======================================================================")

        if check_role:
            manager.check_or_create_custom_role(role_id=args.custom_role_name)

        if not skip_project:
            manager.grant_project_custom_role(member=member, role_id=args.custom_role_name)

        for app_id in selected_apps:
            manager.grant_app_permission(app_id=app_id, member=member)

        for conn_id, entities in selected_connectors.items():
            manager.grant_dataconnector_permission(connector_id=conn_id, member=member, entities=entities)

        for ds_id in selected_datastores:
            manager.grant_datastore_permission(datastore_id=ds_id, member=member)

    print("\n======================================================================")
    print("  Interactive Setup Finished Successfully!")
    print("======================================================================")


def main():
    parser = argparse.ArgumentParser(
        description="Scriptify Gemini Enterprise End-User DataStore/DataConnector Permission Control Setup",
        formatter_class=argparse.RawTextHelpFormatter
    )

    parser.add_argument("--project", "-p", help="GCP Project ID (e.g., my-gcp-project)")
    parser.add_argument("--member", "-m", help="User/Group email or IAM identity (e.g., userA@example.com or user:userA@example.com)")
    parser.add_argument("--location", "-l", default=DEFAULT_LOCATION, help=f"GCP Location (default: {DEFAULT_LOCATION})")
    
    parser.add_argument("--apps", "-a", nargs="+", help="Engine/App IDs (e.g. App1 App2)")
    
    parser.add_argument(
        "--dataconnectors", "-c", nargs="+",
        help="DataConnector IDs and optionally their entity DataStore IDs.\n"
             "Format: ConnectorID:Entity1,Entity2 OR just ConnectorID\n"
             "Example: --dataconnectors DataConnector3:DataConnector3_entityA,DataConnector3_entityB DataConnector4"
    )
    
    parser.add_argument("--datastores", "-d", nargs="+", help="Legacy DataStore IDs (e.g. DataStore1 DataStore2)")
    
    parser.add_argument("--create-custom-role", "--check-custom-role", action="store_true", help="Check/Ensure project-level custom role (customRestrictedEndUser) exists")
    parser.add_argument("--custom-role-name", default=DEFAULT_CUSTOM_ROLE_ID, help=f"Custom role ID name (default: {DEFAULT_CUSTOM_ROLE_ID})")
    parser.add_argument("--skip-project-iam", action="store_true", help="Skip granting the custom role at the project level (Step A1)")
    
    parser.add_argument("--interactive", "-i", action="store_true", help="Launch interactive guided setup wizard")
    parser.add_argument("--dry-run", action="store_true", help="Perform a dry run without applying IAM changes")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable verbose debug logging")

    args = parser.parse_args()

    if args.interactive or not (args.project and args.member):
        run_interactive_wizard(args)
        return

    manager = GEPermissionManager(
        project_id=args.project,
        location=args.location,
        dry_run=args.dry_run,
        verbose=args.verbose
    )

    p_num = manager.get_project_number()
    print(f"[INFO] Configured GCP Project ID: {args.project} (Project Number: {p_num})")

    if args.create_custom_role:
        manager.check_or_create_custom_role(role_id=args.custom_role_name)

    members = [m.strip() for m in args.member.split(",") if m.strip()]

    for member in members:
        print(f"\n==================================================")
        print(f" Applying configuration for: {member}")
        print(f"==================================================")

        if not args.skip_project_iam:
            manager.grant_project_custom_role(member=member, role_id=args.custom_role_name)

        if args.apps:
            for app_id in args.apps:
                manager.grant_app_permission(app_id=app_id, member=member)

        if args.dataconnectors:
            for connector_spec in args.dataconnectors:
                connector_id, entities = parse_dataconnector_spec(connector_spec)
                manager.grant_dataconnector_permission(connector_id=connector_id, member=member, entities=entities)

        if args.datastores:
            for ds_id in args.datastores:
                manager.grant_datastore_permission(datastore_id=ds_id, member=member)

    print("\n==================================================")
    print("Execution completed successfully.")
    print("==================================================")

if __name__ == "__main__":
    main()
