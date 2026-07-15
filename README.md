# Gemini Enterprise End-User DataConnector-level Permission Setup

Automates DataConnector-level IAM configurations for Gemini Enterprise (GE) End Users.

---

## 🚀 Quick Start

### Option 1: Interactive Guided Wizard (Recommended)
```bash
python3 setup_ge_permissions.py --interactive
```

### Option 2: Direct Command Execution
```bash
python3 setup_ge_permissions.py \
  --project YOUR_PROJECT_ID \
  --member userA@example.com \
  --create-custom-role \
  --apps App1 \
  --dataconnectors DataConnector3:DataConnector3_entityA,DataConnector3_entityB \
  --datastores DataStore1
```

### Option 3: Dry-Run Preview
```bash
python3 setup_ge_permissions.py --project YOUR_PROJECT_ID --member userA@example.com --dry-run -v
```

---

## ⚙️ CLI Reference

| Parameter | Short | Description |
|---|---|---|
| `--project` | `-p` | GCP Project ID |
| `--member` | `-m` | Target User/Group email(s) (comma-separated for multiple) |
| `--location` | `-l` | GCP Location (default: `global`) |
| `--apps` | `-a` | Space-separated GE Engine/App IDs |
| `--dataconnectors` | `-c` | Connector spec (`ConnectorID:Entity1,Entity2` or `ConnectorID`) |
| `--datastores` | `-d` | Space-separated Legacy DataStore IDs |
| `--interactive` | `-i` | Launch guided setup wizard |
| `--create-custom-role` | | Check/create project custom role `customRestrictedEndUser` (Appendix A) |
| `--skip-project-iam` | | Skip project-level custom role binding (Step A1) |
| `--dry-run` | | Preview changes without modifying live IAM policies |

---

## 📋 Steps Executed

1. **Appendix A**: Checks/Creates `customRestrictedEndUser` custom role with `discoveryengine.locations.buildAuthorizationUrl`.
2. **Step A1**: Grants `projects/{PROJECT_ID}/roles/customRestrictedEndUser` to user at Project Level.
3. **Step A2**: Read–Modify–Write grant of `roles/discoveryengine.agentspaceUser` on Engine (App) resources.
4. **Step A3**: Read–Modify–Write grant of `roles/discoveryengine.agentspaceUser` on DataConnector collections & entity DataStores.
5. **Step A4**: Read–Modify–Write grant of `roles/discoveryengine.agentspaceUser` on Legacy DataStores.
6. **Post-Audit**: Re-fetches policy after each step to verify active binding (`[VERIFIED ✓]`).

---

## 📌 Prerequisites & Troubleshooting

- **Mendel Feature Flag**: Project number must be allowlisted under the Mendel feature flag (`bogao@`).
- **Engine Attachment**: A DataStore/Connector will only show under an App if it is linked to that App Engine in the console.
- **Optional Resources**: Passing `--apps`, `--dataconnectors`, or `--datastores` is optional; empty resource types are automatically skipped.
