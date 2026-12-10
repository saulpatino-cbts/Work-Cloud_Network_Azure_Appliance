locals {
  server_name   = "${var.name_prefix}-psql"
  database_name = "cna"

  # The one declaration of the server's TCP port. Azure Database for PostgreSQL
  # Flexible Server does not expose a port attribute, so the value has to be
  # stated somewhere; it is stated here and nowhere else, so the connection
  # string and the `server_port` output can never disagree, and CI reads the
  # output instead of writing a second literal into a probe command.
  server_port = 5432
}
