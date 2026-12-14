terraform {
  required_version = ">= 1.11.0"

  required_providers {
    edge = {
      source  = "registry.opentofu.org/takos-inc/edge"
      version = "~> 1.0"
    }
  }
}

locals {
  worker_artifact = {
    url    = var.worker_manifest_url
    sha256 = var.worker_manifest_sha256
  }

  schema_artifact = {
    url    = var.schema_manifest_url
    sha256 = var.schema_manifest_sha256
  }

  has_assets = var.assets_manifest_url != null && var.assets_manifest_sha256 != null

  assets_artifact = local.has_assets ? {
    url    = var.assets_manifest_url
    sha256 = var.assets_manifest_sha256
  } : null

  has_secrets       = length(var.required_sensitive_vars) > 0
  sorted_handlers   = sort(tolist(var.handlers))
  sorted_secrets    = sort(tolist(var.required_sensitive_vars))
  worker_rev        = substr(sha256(jsonencode(local.worker_artifact)), 0, 16)
  schema_rev        = substr(sha256(jsonencode(local.schema_artifact)), 0, 16)
  assets_rev        = local.has_assets ? substr(sha256(jsonencode(local.assets_artifact)), 0, 16) : null
  database_name     = "${var.project_name}-${var.database_name_suffix}"
  normalized_kv     = { for k in sort(keys(var.kv_bindings)) : k => "${var.project_name}-${var.kv_bindings[k]}" }
  normalized_bucket = { for k in sort(keys(var.bucket_bindings)) : k => "${var.project_name}-${var.bucket_bindings[k]}" }

  version_rev = substr(sha256(jsonencode({
    worker                 = local.worker_rev
    schema                 = local.schema_rev
    assets                 = local.assets_rev
    run_worker_first       = local.has_assets ? var.run_worker_first : null
    not_found_handling     = local.has_assets ? var.not_found_handling : null
    handlers               = local.sorted_handlers
    vars                   = var.vars
    required_sensitive     = local.sorted_secrets
    private_inputs_version = local.has_secrets ? var.private_inputs_wo_version : null
    sqlite_binding         = { (var.database_binding_name) = local.database_name }
    kv_bindings            = local.normalized_kv
    bucket_bindings        = local.normalized_bucket
  })), 0, 16)
}

resource "edge_module_worker" "app" {
  name = var.project_name
}

resource "edge_sqlite_database" "database" {
  name = local.database_name
}

resource "edge_sqlite_migration_set" "schema" {
  name = "${var.project_name}-s-${local.schema_rev}"
  spec = {
    artifact = local.schema_artifact
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "edge_sqlite_migration_application" "schema" {
  name = "${var.project_name}-m-${local.schema_rev}"
  spec = {
    database      = { resource_uid = edge_sqlite_database.database.id }
    migration_set = { resource_uid = edge_sqlite_migration_set.schema.id }
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "edge_kv_namespace" "kv" {
  for_each = var.kv_bindings
  name     = "${var.project_name}-${each.value}"
}

resource "edge_object_bucket" "bucket" {
  for_each = var.bucket_bindings
  name     = "${var.project_name}-${each.value}"
}

resource "edge_worker_bundle" "app" {
  name = "${var.project_name}-w-${local.worker_rev}"
  spec = {
    artifact = local.worker_artifact
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "edge_static_asset_bundle" "assets" {
  count = local.has_assets ? 1 : 0

  name = "${var.project_name}-a-${local.assets_rev}"
  spec = {
    artifact = local.assets_artifact
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "edge_worker_version" "app" {
  name                      = "${var.project_name}-v-${local.version_rev}"
  private_inputs_wo         = local.has_secrets ? var.private_inputs_wo : null
  private_inputs_wo_version = local.has_secrets ? var.private_inputs_wo_version : null

  spec = {
    worker                  = { resource_uid = edge_module_worker.app.id }
    bundle                  = { resource_uid = edge_worker_bundle.app.id }
    handlers                = local.sorted_handlers
    vars_json               = jsonencode(var.vars)
    required_sensitive_vars = local.sorted_secrets
    sqlite_bindings = [{
      name     = var.database_binding_name
      resource = { resource_uid = edge_sqlite_database.database.id }
    }]
    kv_bindings = [
      for name in sort(keys(var.kv_bindings)) : {
        name     = name
        resource = { resource_uid = edge_kv_namespace.kv[name].id }
      }
    ]
    bucket_bindings = [
      for name in sort(keys(var.bucket_bindings)) : {
        name     = name
        resource = { resource_uid = edge_object_bucket.bucket[name].id }
      }
    ]
    assets = local.has_assets ? {
      bundle             = { resource_uid = edge_static_asset_bundle.assets[0].id }
      run_worker_first   = var.run_worker_first
      not_found_handling = var.not_found_handling
    } : null
  }

  depends_on = [edge_sqlite_migration_application.schema]

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = (var.assets_manifest_url == null) == (var.assets_manifest_sha256 == null)
      error_message = "assets_manifest_url and assets_manifest_sha256 must either both be set or both be null."
    }

    precondition {
      condition     = !local.has_secrets || (var.private_inputs_wo_version != null && length(trimspace(var.private_inputs_wo_version)) > 0)
      error_message = "private_inputs_wo_version must be set to a non-empty string when required_sensitive_vars is non-empty."
    }

    precondition {
      condition     = local.has_secrets || var.private_inputs_wo_version == null
      error_message = "private_inputs_wo_version must be null when required_sensitive_vars is empty."
    }

    precondition {
      condition     = !local.has_assets || !var.run_worker_first || contains(var.handlers, "fetch")
      error_message = "run_worker_first = true requires \"fetch\" in handlers."
    }
  }
}

resource "edge_worker_deployment" "app" {
  name = "${var.project_name}-deploy"
  spec = {
    worker = { resource_uid = edge_module_worker.app.id }
    versions = [{
      worker_version = { resource_uid = edge_worker_version.app.id }
      weight         = 10000
    }]
  }
}

resource "edge_worker_endpoint" "app" {
  name = "${var.project_name}-endpoint"
  spec = {
    worker = { resource_uid = edge_module_worker.app.id }
  }

  depends_on = [edge_worker_deployment.app]
}

resource "edge_worker_cron_trigger" "cron" {
  count = var.cron_schedule != null ? 1 : 0

  name = "${var.project_name}-cron"
  spec = {
    worker = { resource_uid = edge_module_worker.app.id }
    cron   = var.cron_schedule
  }

  depends_on = [edge_worker_deployment.app]

  lifecycle {
    precondition {
      condition     = contains(var.handlers, "scheduled")
      error_message = "cron_schedule requires \"scheduled\" in handlers."
    }
  }
}
