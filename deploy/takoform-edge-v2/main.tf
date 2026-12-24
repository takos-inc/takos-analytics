terraform {
  required_version = ">= 1.11.0"

  required_providers {
    edge = {
      source  = "registry.opentofu.org/takos-inc/edge"
      version = "~> 2.0"
    }
    random = {
      source  = "registry.opentofu.org/hashicorp/random"
      version = "= 3.9.0"
    }
  }
}

locals {
  # Collision-free Capsule name normalization: reserve the `cap-` prefix for hashed fallback names.
  edge_project_name = can(regex("^[a-z][a-z0-9-]{1,50}[a-z0-9]$", var.project_name)) && !startswith(var.project_name, "cap-") ? var.project_name : "cap-${substr(var.project_name, 0, 40)}-${substr(sha256(var.project_name), 0, 6)}"

  worker_artifact = {
    url    = var.worker_manifest_url
    sha256 = var.worker_manifest_sha256
  }
  assets_artifact = {
    url    = var.assets_manifest_url
    sha256 = var.assets_manifest_sha256
  }
  schema_artifact = {
    url    = var.schema_manifest_url
    sha256 = var.schema_manifest_sha256
  }

  accounts_issuer_url     = trimsuffix(trimspace(var.takosumi_accounts_issuer_url), "/")
  accounts_client_id      = trimspace(var.takosumi_accounts_client_id)
  accounts_owner_sub      = trimspace(var.takosumi_accounts_owner_sub)
  mcp_interface_owner_sub = trimspace(var.mcp_interface_owner_sub)
  redirect_uri            = trimspace(var.takosumi_accounts_redirect_uri)
  workspace_id            = trimspace(var.takosumi_workspace_id)
  capsule_id              = trimspace(var.app_capsule_id)

  has_oidc               = local.accounts_issuer_url != "" && local.accounts_client_id != ""
  has_session_secret_var = nonsensitive(trimspace(var.app_session_secret) != "")
  has_client_secret_var  = nonsensitive(trimspace(var.takosumi_accounts_client_secret) != "")
  has_app_access_token   = nonsensitive(trimspace(var.app_access_token) != "")
  has_mcp_auth_token     = nonsensitive(trimspace(var.mcp_auth_token) != "")

  needs_session_secret    = local.has_oidc || local.has_app_access_token
  allocate_session_secret = local.needs_session_secret && !local.has_session_secret_var
  session_secret          = local.has_session_secret_var ? trimspace(var.app_session_secret) : (local.allocate_session_secret ? random_bytes.app_session_secret[0].hex : "")

  allocate_mcp_auth_token = !local.has_mcp_auth_token && !var.mcp_allow_unauthenticated
  effective_mcp_token     = local.has_mcp_auth_token ? trimspace(var.mcp_auth_token) : (local.allocate_mcp_auth_token ? random_bytes.mcp_auth_token[0].hex : "")
  deliver_mcp_auth_token  = local.has_mcp_auth_token || local.allocate_mcp_auth_token

  effective_allow_unauth_ui = var.allow_unauthenticated_access && !local.has_oidc && !local.has_app_access_token

  worker_vars = merge(
    var.app_url != "" ? { APP_URL = var.app_url } : {},
    local.workspace_id != "" ? { APP_WORKSPACE_ID = local.workspace_id } : {},
    local.capsule_id != "" ? { APP_CAPSULE_ID = local.capsule_id } : {},
    local.accounts_issuer_url != "" ? { OIDC_ISSUER_URL = local.accounts_issuer_url } : {},
    local.has_oidc ? { OIDC_CLIENT_ID = local.accounts_client_id } : {},
    local.has_oidc && local.redirect_uri != "" ? { OIDC_REDIRECT_URI = local.redirect_uri } : {},
    local.has_oidc && local.accounts_owner_sub != "" ? { OIDC_OWNER_SUB = local.accounts_owner_sub } : {},
    local.mcp_interface_owner_sub != "" ? { MCP_INTERFACE_OWNER_SUB = local.mcp_interface_owner_sub } : {},
    local.effective_allow_unauth_ui ? { ALLOW_UNAUTHENTICATED_ACCESS = "1" } : {},
    var.mcp_allow_unauthenticated ? { MCP_ALLOW_UNAUTHENTICATED = "1" } : {},
  )

  worker_private_names = sort(concat(
    local.needs_session_secret ? ["APP_SESSION_SECRET"] : [],
    local.has_oidc && local.has_client_secret_var ? ["OIDC_CLIENT_SECRET"] : [],
    local.has_app_access_token ? ["APP_ACCESS_TOKEN"] : [],
    local.deliver_mcp_auth_token ? ["MCP_AUTH_TOKEN"] : [],
  ))

  worker_private_inputs = merge(
    local.needs_session_secret ? { APP_SESSION_SECRET = local.session_secret } : {},
    local.has_oidc && local.has_client_secret_var ? { OIDC_CLIENT_SECRET = trimspace(var.takosumi_accounts_client_secret) } : {},
    local.has_app_access_token ? { APP_ACCESS_TOKEN = trimspace(var.app_access_token) } : {},
    local.deliver_mcp_auth_token ? { MCP_AUTH_TOKEN = local.effective_mcp_token } : {},
  )
}

resource "random_bytes" "app_session_secret" {
  count  = local.allocate_session_secret ? 1 : 0
  length = 32
}

resource "random_bytes" "mcp_auth_token" {
  count  = local.allocate_mcp_auth_token ? 1 : 0
  length = 32
}

resource "edge_sqlite_database" "database" {
  name = "${local.edge_project_name}-db"
  spec = {}
}

resource "edge_sqlite_migration" "schema" {
  name = "${local.edge_project_name}-schema"
  spec = {
    database = {
      resource_uid = edge_sqlite_database.database.id
    }
    manifest = local.schema_artifact
  }
}

resource "edge_worker" "worker" {
  name                      = local.edge_project_name
  private_inputs_wo         = length(local.worker_private_names) > 0 ? local.worker_private_inputs : null
  private_inputs_wo_version = length(local.worker_private_names) > 0 ? var.private_inputs_version : null

  spec = {
    compatibility_date = "2026-07-16"
    code = {
      manifest = local.worker_artifact
    }
    assets = {
      manifest           = local.assets_artifact
      binding            = "ASSETS"
      run_worker_first   = true
      html_handling      = "none"
      not_found_handling = "none"
    }
    vars             = local.worker_vars
    required_secrets = local.worker_private_names
    bindings = {
      sqlite = {
        DB = { resource_uid = edge_sqlite_database.database.id }
      }
    }
  }

  depends_on = [edge_sqlite_migration.schema]

  lifecycle {
    precondition {
      condition     = local.effective_allow_unauth_ui || local.has_oidc || local.has_app_access_token
      error_message = "Takos Analytics UI requires OIDC, app_access_token, or allow_unauthenticated_access = true."
    }

    precondition {
      condition     = local.deliver_mcp_auth_token || var.mcp_allow_unauthenticated
      error_message = "Streamable-HTTP /mcp requires mcp_auth_token (auto-generated when omitted) or explicit mcp_allow_unauthenticated = true."
    }

    precondition {
      condition     = local.redirect_uri == "" || var.app_url == "" || local.redirect_uri == "${var.app_url}/api/auth/callback"
      error_message = "takosumi_accounts_redirect_uri must equal <app_url>/api/auth/callback when app_url is set."
    }
  }
}
