data "warden_caller" "me" {}

output "who" {
  value = data.warden_caller.me.principal
}
