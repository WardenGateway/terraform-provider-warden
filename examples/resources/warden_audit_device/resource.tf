variable "siem_hmac_key" {
  description = "The key Warden hashes the SIEM log's values with, which the SIEM holds too"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# Audit devices are global: each records the requests of every namespace.
# This provider configuration has no namespace.

# Warden starts a new file each day; two weeks of them are kept, since
# rotate_size = 0 turns off the rotation at 100 MB, which would start more
# than one a day. The client IP is logged hashed, as the credentials Warden
# issues always are.
resource "warden_audit_device" "primary" {
  path        = "main-log"
  type        = "file"
  description = "Every request, kept two weeks."

  config = {
    file_path   = "/var/log/warden/audit.log"
    rotate_size = 0
    max_backups = 14
    salt_fields = ["request.client_ip"]
  }
}

# A second device, on another disk, whose file a log shipper sends to the
# SIEM. Warden serves a request while either device can record it, so a full
# disk under one doesn't stop Warden.
resource "warden_audit_device" "siem" {
  path        = "siem-log"
  type        = "file"
  description = "Sent to the SIEM."

  config = {
    file_path    = "/mnt/audit/warden/siem.log"
    file_mode    = "0640" # readable by the shipper's group
    flush_period = "1s"   # entries reach the file within a second

    # The SIEM keeps the history: Warden starts a new file at 1 GiB rather
    # than each day, and keeps two rotated ones, so this disk holds three
    # files at most, whatever the traffic.
    rotate_daily = false
    rotate_size  = 1073741824
    max_backups  = 2

    # The name each caller signed in as is hashed too, and the policy
    # decisions, which the SIEM doesn't index, are left out.
    salt_fields = ["request.client_ip", "auth.alias_name"]
    omit_fields = ["auth.policy_results"]
  }

  # The SIEM holds the key: to find someone's requests, it hashes their
  # sign-in name and searches for the hash. Set here, the key outlives a
  # replacement of the device, so the hashes stay the same.
  hmac_key_wo         = var.siem_hmac_key # never in the plan or the state
  hmac_key_wo_version = 1                 # change it to send a new key
}
