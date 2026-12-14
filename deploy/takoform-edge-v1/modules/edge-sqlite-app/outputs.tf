output "launch_url" {
  description = "Canonical HTTPS URL assigned by the Edge WorkerEndpoint."
  value       = edge_worker_endpoint.app.url
}

output "app_url" {
  description = "Canonical application origin without a trailing slash."
  value       = trimsuffix(edge_worker_endpoint.app.url, "/")
}

output "worker_name" {
  description = "Portable Edge ModuleWorker name."
  value       = edge_module_worker.app.name
}

output "edge_resource_ids" {
  description = "Host-issued Edge 1.0.0 Resource UIDs created for this full-stack SQLite Worker application."
  value = {
    worker                = edge_module_worker.app.id
    worker_bundle         = edge_worker_bundle.app.id
    static_assets         = local.has_assets ? edge_static_asset_bundle.assets[0].id : null
    database              = edge_sqlite_database.database.id
    migration_set         = edge_sqlite_migration_set.schema.id
    migration_application = edge_sqlite_migration_application.schema.id
    worker_version        = edge_worker_version.app.id
    worker_deployment     = edge_worker_deployment.app.id
    worker_endpoint       = edge_worker_endpoint.app.id
    kv_namespaces         = { for k, v in edge_kv_namespace.kv : k => v.id }
    object_buckets        = { for k, v in edge_object_bucket.bucket : k => v.id }
    cron_trigger          = var.cron_schedule != null ? edge_worker_cron_trigger.cron[0].id : null
  }
}
