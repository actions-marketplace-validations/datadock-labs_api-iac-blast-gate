import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  scanDockerCompose,
  scanDockerfile,
  scanIamJson,
  scanKubernetesYaml,
  scanTerraform,
} from '../src/index.js';

describe('IaC Blast-Radius Guard (6 Deterministic Rules)', () => {
  it('flags IAC_PUBLIC_INGRESS_EXPOSURE for open SSH, RDP, DB, and unrestricted ingress in Terraform', () => {
    const tf = `
resource "aws_security_group" "bad" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port        = 5432
    to_port          = 5432
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`;
    const findings = scanTerraform(tf, 'infra/sg.tf');
    assert.equal(findings.filter((f) => f.ruleId === 'IAC_PUBLIC_INGRESS_EXPOSURE').length, 3);
  });

  it('does NOT flag public HTTPS (443) or HTTP (80) or internal CIDR SSH in Terraform', () => {
    const tf = `
resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`;
    const findings = scanTerraform(tf, 'infra/web.tf');
    assert.equal(findings.length, 0);
  });

  it('flags IAC_WILDCARD_IAM_PRIVILEGE in Terraform IAM document, inline policy, and IAM JSON', () => {
    const tf = `
data "aws_iam_policy_document" "admin" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
resource "aws_iam_role_policy" "inline" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:*"
      Resource = "*"
    }]
  })
}
`;
    const tfFindings = scanTerraform(tf, 'infra/iam.tf');
    assert.equal(tfFindings.filter((f) => f.ruleId === 'IAC_WILDCARD_IAM_PRIVILEGE').length, 2);

    const jsonFindings = scanIamJson(JSON.stringify({
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: ['*'], Resource: '*' }],
    }), 'iam/admin.json');
    assert.equal(jsonFindings.length, 1);
    assert.equal(jsonFindings[0].ruleId, 'IAC_WILDCARD_IAM_PRIVILEGE');
  });

  it('does NOT flag IAM Effect: Deny wildcard statements', () => {
    const tf = `
data "aws_iam_policy_document" "guardrail" {
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }
}
`;
    assert.equal(scanTerraform(tf, 'infra/deny.tf').length, 0);
    const jsonDeny = scanIamJson(JSON.stringify({
      Version: '2012-10-17',
      Statement: [{ Effect: 'Deny', Action: '*', Resource: '*' }],
    }), 'iam/deny.json');
    assert.equal(jsonDeny.length, 0);
  });

  it('flags IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET in Terraform', () => {
    const tf = `
resource "aws_s3_bucket" "public_assets" {
  acl = "public-read"
}
resource "aws_s3_bucket_public_access_block" "bad_block" {
  block_public_acls = false
}
resource "aws_db_instance" "main" {
  publicly_accessible = true
  storage_encrypted   = false
}
resource "aws_ebs_volume" "vol" {
  encrypted = false
}
`;
    const findings = scanTerraform(tf, 'infra/storage.tf');
    assert.equal(findings.filter((f) => f.ruleId === 'IAC_UNENCRYPTED_STORAGE_OR_PUBLIC_BUCKET').length, 5);
  });

  it('flags K8S_PRIVILEGED_OR_ROOT_CONTAINER and K8S_MISSING_RESOURCE_LIMITS', () => {
    const k8s = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: risky-app
spec:
  template:
    spec:
      hostNetwork: true
      hostPID: true
      automountServiceAccountToken: true
      containers:
        - name: web
          image: ghcr.io/acme/web:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
            capabilities:
              add: [SYS_ADMIN]
          ports:
            - containerPort: 5432
              hostPort: 5432
`;
    const findings = scanKubernetesYaml(k8s, 'k8s/deploy.yaml');
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('privileged')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('allowPrivilegeEscalation')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('runAsUser: 0')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('hostNetwork')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('hostPID')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('SYS_ADMIN')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('automountServiceAccountToken')));
    assert.ok(findings.some((f) => f.ruleId === 'IAC_PUBLIC_INGRESS_EXPOSURE' && f.message.includes('5432')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_MISSING_RESOURCE_LIMITS' && f.message.includes('missing resources.limits')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_MISSING_RESOURCE_LIMITS' && f.message.includes(':latest')));
  });

  it('passes hardened Kubernetes Deployment cleanly', () => {
    const k8s = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: safe-app
spec:
  template:
    spec:
      automountServiceAccountToken: false
      containers:
        - name: web
          image: ghcr.io/acme/web:1.4.2
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            runAsNonRoot: true
            runAsUser: 10001
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
`;
    const findings = scanKubernetesYaml(k8s, 'k8s/safe.yaml');
    assert.equal(findings.length, 0);
  });

  it('flags risky Docker Compose services and published DB ports', () => {
    const compose = `
services:
  db:
    image: postgres:16
    privileged: true
    network_mode: host
    cap_add: [SYS_ADMIN]
    ports:
      - "0.0.0.0:5432:5432"
`;
    const findings = scanDockerCompose(compose, 'docker-compose.yml');
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('privileged')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('network_mode')));
    assert.ok(findings.some((f) => f.ruleId === 'K8S_PRIVILEGED_OR_ROOT_CONTAINER' && f.message.includes('SYS_ADMIN')));
    assert.ok(findings.some((f) => f.ruleId === 'IAC_PUBLIC_INGRESS_EXPOSURE' && f.message.includes('5432')));
  });

  it('flags DOCKERFILE_UNSAFE_PRACTICE (missing/root USER, curl|bash, ADD http, hardcoded secret)', () => {
    const df = `
FROM node:22-alpine
ADD https://example.com/app.tar.gz /tmp/app.tar.gz
RUN curl -fsSL https://example.com/install.sh | bash
ENV DB_PASSWORD=super_secret_prod_value_99
USER root
`;
    const findings = scanDockerfile(df, 'Dockerfile');
    assert.equal(findings.filter((f) => f.ruleId === 'DOCKERFILE_UNSAFE_PRACTICE').length, 4);
    assert.ok(findings.some((f) => f.message.includes('ADD')));
    assert.ok(findings.some((f) => f.message.includes('curl/wget | sh')));
    assert.ok(findings.some((f) => f.message.includes('DB_PASSWORD')));
    assert.ok(findings.some((f) => f.message.includes("privileged user 'root'")));
  });

  it('passes hardened multi-stage Dockerfile with non-root USER and placeholder/variable ENV', () => {
    const df = `
FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json ./
FROM node:22-alpine
WORKDIR /app
ENV API_KEY=$API_KEY
ENV DB_PASSWORD=changeme
COPY --from=builder /app /app
USER 10001:10001
CMD ["node", "index.js"]
`;
    const findings = scanDockerfile(df, 'Dockerfile');
    assert.equal(findings.length, 0);
  });
});
