package security

import rego.v1

# Public IPv4 or IPv6 access
is_public(rule) if {
    "0.0.0.0/0" in object.get(rule, "cidr_blocks", [])
}

is_public(rule) if {
    "::/0" in object.get(rule, "ipv6_cidr_blocks", [])
}

# Check whether a port is exposed
exposes_port(rule, port) if {
    rule.from_port <= port
    rule.to_port >= port
}

exposes_port(rule, port) if {
    rule.protocol == "-1"
}

# 1. Public SSH
deny contains msg if {
    some r in input.resources
    r.type == "aws_security_group"
    some rule in r.config.ingress
    is_public(rule)
    exposes_port(rule, 22)

    msg := sprintf(
        "CRITICAL: %s exposes SSH to the internet",
        [r.name]
    )
}

# 2. Public RDP
deny contains msg if {
    some r in input.resources
    r.type == "aws_security_group"
    some rule in r.config.ingress
    is_public(rule)
    exposes_port(rule, 3389)

    msg := sprintf(
        "CRITICAL: %s exposes RDP to the internet",
        [r.name]
    )
}

# 3. Public database ports
deny contains msg if {
    some r in input.resources
    r.type == "aws_security_group"
    some rule in r.config.ingress
    is_public(rule)

    some port in [3306, 5432, 1433, 27017, 6379, 1521]
    exposes_port(rule, port)

    msg := sprintf(
        "CRITICAL: %s exposes database port %d",
        [r.name, port]
    )
}

# 4. Unrestricted inbound traffic
deny contains msg if {
    some r in input.resources
    r.type == "aws_security_group"
    some rule in r.config.ingress
    is_public(rule)
    rule.protocol == "-1"

    msg := sprintf(
        "CRITICAL: %s allows unrestricted inbound traffic",
        [r.name]
    )
}

# 5. Public S3 bucket ACL
deny contains msg if {
    some r in input.resources
    r.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
    r.config.acl in {"public-read", "public-read-write"}

    msg := sprintf(
        "HIGH: %s has a public S3 bucket ACL",
        [r.name]
    )
}

# 6. Unencrypted EBS volume
deny contains msg if {
    some r in input.resources
    r.type == "aws_ebs_volume"
    object.get(r.config, "encrypted", false) == false

    msg := sprintf(
        "HIGH: %s has EBS encryption disabled",
        [r.name]
    )
}

# 7. Unencrypted RDS database
deny contains msg if {
    some r in input.resources
    r.type == "aws_db_instance"
    object.get(r.config, "storage_encrypted", false) == false

    msg := sprintf(
        "HIGH: %s has RDS encryption disabled",
        [r.name]
    )
}

# 8. Publicly accessible RDS
deny contains msg if {
    some r in input.resources
    r.type == "aws_db_instance"
    r.config.publicly_accessible == true

    msg := sprintf(
        "HIGH: %s is a publicly accessible RDS instance",
        [r.name]
    )
}

# 9. Disabled CloudTrail logging
deny contains msg if {
    some r in input.resources
    r.type == "aws_cloudtrail"
    r.config.enable_logging == false

    msg := sprintf(
        "HIGH: %s has CloudTrail logging disabled",
        [r.name]
    )
}

# 10. Disabled S3 versioning
deny contains msg if {
    some r in input.resources
    r.type == "aws_s3_bucket_versioning"
    some config in r.config.versioning_configuration
    config.status != "Enabled"

    msg := sprintf(
        "MEDIUM: %s has S3 versioning disabled",
        [r.name]
    )
}