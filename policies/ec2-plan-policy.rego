# policies/ec2-plan-policy.rego
# OPA Policy for EC2 Instance Deployment Standards
# Policy Type: PLAN

package spacelift

# ============================================================================
# CONFIGURATION - Approved Values
# ============================================================================

# Approved instance types by environment
approved_instance_types := {
    "dev": ["t3.micro", "t3.small", "t2.micro", "t2.small"],
    "staging": ["t3.micro", "t3.small", "t3.medium"],
    "prod": ["t3.small", "t3.medium", "t3.large", "t3.xlarge"]
}

# Required tags for all EC2 instances
required_tags := ["Environment", "Owner", "Name"]

# Maximum root volume size in GB
max_root_volume_gb := 100

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

# Check if a resource is an EC2 instance being created or updated
is_ec2_instance(resource) {
    resource.type == "aws_instance"
    resource.change.actions[_] != "delete"
}

# Check if a resource is a security group rule
is_security_group_rule(resource) {
    resource.type == "aws_security_group_rule"
    resource.change.actions[_] != "delete"
}

# Check if a resource is a security group
is_security_group(resource) {
    resource.type == "aws_security_group"
    resource.change.actions[_] != "delete"
}

# Get the planned values (after) for a resource
planned_values(resource) := resource.change.after

# Get environment from tags, default to "unknown"
get_environment(resource) := env {
    values := planned_values(resource)
    env := values.tags.Environment
} else := "unknown"

# ============================================================================
# DENY RULES - Block Non-Compliant Changes
# ============================================================================

# RULE 1: Enforce approved instance types
deny[reason] {
    resource := input.terraform.resource_changes[_]
    is_ec2_instance(resource)
    
    values := planned_values(resource)
    instance_type := values.instance_type
    env := get_environment(resource)
    
    # Get approved types for this environment
    approved := approved_instance_types[env]
    
    # Check if instance type is NOT in approved list
    not instance_type in approved
    
    reason := sprintf(
        "EC2 instance '%s': Instance type '%s' is not approved for %s environment. Approved types: %v",
        [resource.address, instance_type, env, approved]
    )
}

# RULE 2: Enforce required tags
deny[reason] {
    resource := input.terraform.resource_changes[_]
    is_ec2_instance(resource)
    
    values := planned_values(resource)
    required_tag := required_tags[_]
    
    # Check if tag is missing or empty
    not values.tags[required_tag]
    
    reason := sprintf(
        "EC2 instance '%s': Required tag '%s' is missing. All instances must have: %v",
        [resource.address, required_tag, required_tags]
    )
}

# RULE 3: Block public IPs in production
deny[reason] {
    resource := input.terraform.resource_changes[_]
    is_ec2_instance(resource)
    
    values := planned_values(resource)
    env := get_environment(resource)
    
    env == "prod"
    values.associate_public_ip_address == true
    
    reason := sprintf(
        "EC2 instance '%s': Public IP addresses are not allowed in production. Use a load balancer or bastion host instead.",
        [resource.address]
    )
}

# RULE 4: Require encrypted root volumes
deny[reason] {
    resource := input.terraform.resource_changes[_]
    is_ec2_instance(resource)
    
    values := planned_values(resource)
    root_block := values.root_block_device[_]
    
    root_block.encrypted != true
    
    reason := sprintf(
        "EC2 instance '%s': Root volume must be encrypted. Set encrypted = true in root_block_device.",
        [resource.address]
    )
}

# RULE 5: Limit root volume size
deny[reason] {
    resource := input.terraform.resource_changes[_]
    is_ec2_instance(resource)
    
    values := planned_values(resource)
    root_block := values.root_block_device[_]
    
    root_block.volume_size > max_root_volume_gb
    
    reason := sprintf(
        "EC2 instance '%s': Root volume size %d GB exceeds maximum allowed %d GB.",
        [resource.address, root_block.volume_size, max_root_volume_gb]
    )
}

# RULE 6: Block 0.0.0.0/0 SSH access
deny[reason] {
    resource := input.terraform.resource_changes[_]
    is_security_group_rule(resource)
    
    values := planned_values(resource)
    
    values.type == "ingress"
    values.from_port <= 22
    values.to_port >= 22
    
    cidr := values.cidr_blocks[_]
    cidr == "0.0.0.0/0"
    
    reason := sprintf(
        "Security group rule '%s': SSH (port 22) access from 0.0.0.0/0 is not allowed. Use specific CIDR ranges.",
        [resource.address]
    )
}

# ============================================================================
# WARN RULES - Advisory Messages (Don't Block)
# ============================================================================

# WARN: Recommend IMDSv2
warn[reason] {
    resource := input.terraform.resource_changes[_]
    is_ec2_instance(resource)
    
    values := planned_values(resource)
    metadata := values.metadata_options[_]
    
    metadata.http_tokens != "required"
    
    reason := sprintf(
        "EC2 instance '%s': Consider enabling IMDSv2 by setting http_tokens = 'required' in metadata_options.",
        [resource.address]
    )
}

# WARN: Large instance types in dev
warn[reason] {
    resource := input.terraform.resource_changes[_]
    is_ec2_instance(resource)
    
    values := planned_values(resource)
    env := get_environment(resource)
    
    env == "dev"
    contains(values.instance_type, "large")
    
    reason := sprintf(
        "EC2 instance '%s': Using '%s' in dev environment. Consider using a smaller instance to reduce costs.",
        [resource.address, values.instance_type]
    )
}

# WARN: Missing detailed monitoring in prod
warn[reason] {
    resource := input.terraform.resource_changes[_]
    is_ec2_instance(resource)
    
    values := planned_values(resource)
    env := get_environment(resource)
    
    env == "prod"
    values.monitoring != true
    
    reason := sprintf(
        "EC2 instance '%s': Detailed CloudWatch monitoring is recommended for production instances.",
        [resource.address]
    )
}