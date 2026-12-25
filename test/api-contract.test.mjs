import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  auditApiSpec,
  diffApiSpecs,
  parseOpenApiSpec,
  parseProtoSpec,
} from '../src/index.js';

const BASE_OPENAPI = {
  openapi: '3.0.3',
  info: { title: 'Shop API', version: '1.0.0' },
  servers: [{ url: 'https://api.shop.example' }],
  security: [{ bearerAuth: [] }],
  paths: {
    '/products': {
      get: {
        parameters: [{ name: 'tag', in: 'query', required: false, schema: { type: 'string' } }],
        responses: {
          200: {
            description: 'OK',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    id: { type: 'string' },
                    price: { type: 'integer' },
                    name: { type: 'string' },
                  },
                },
              },
            },
          },
        },
      },
      post: {
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['name'],
                properties: {
                  name: { type: 'string' },
                  sku: { type: 'string' },
                },
              },
            },
          },
        },
        responses: {
          201: { description: 'Created' },
        },
      },
    },
    '/orders': {
      delete: {
        responses: { 204: { description: 'Deleted' } },
      },
    },
  },
};

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

describe('API Contract Diff & OWASP API Top 10', () => {
  it('detects API_ENDPOINT_REMOVED for removed path or HTTP method', () => {
    const head = clone(BASE_OPENAPI);
    delete head.paths['/orders'];
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.ok(findings.some((f) => f.ruleId === 'API_ENDPOINT_REMOVED' && f.severity === 'error' && f.message.includes('DELETE /orders')));
  });

  it('detects API_REQUIRED_PARAM_ADDED for new required query param', () => {
    const head = clone(BASE_OPENAPI);
    head.paths['/products'].get.parameters.push({ name: 'region', in: 'query', required: true, schema: { type: 'string' } });
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.ok(findings.some((f) => f.ruleId === 'API_REQUIRED_PARAM_ADDED' && f.message.includes('region')));
  });

  it('detects API_REQUIRED_PARAM_ADDED when optional param becomes required', () => {
    const head = clone(BASE_OPENAPI);
    head.paths['/products'].get.parameters[0].required = true;
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.ok(findings.some((f) => f.ruleId === 'API_REQUIRED_PARAM_ADDED' && f.message.includes('optional to required')));
  });

  it('detects API_REQUIRED_PARAM_ADDED when requestBody adds a new required field', () => {
    const head = clone(BASE_OPENAPI);
    head.paths['/products'].post.requestBody.content['application/json'].schema.required.push('sku');
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.ok(findings.some((f) => f.ruleId === 'API_REQUIRED_PARAM_ADDED' && f.message.includes("field 'sku'")));
  });

  it('detects API_RESPONSE_SCHEMA_NARROWED for removed 2xx response', () => {
    const head = clone(BASE_OPENAPI);
    delete head.paths['/products'].post.responses['201'];
    head.paths['/products'].post.responses['200'] = { description: 'OK' };
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.ok(findings.some((f) => f.ruleId === 'API_RESPONSE_SCHEMA_NARROWED' && f.message.includes('201')));
  });

  it('detects API_RESPONSE_SCHEMA_NARROWED for removed response property', () => {
    const head = clone(BASE_OPENAPI);
    delete head.paths['/products'].get.responses['200'].content['application/json'].schema.properties.name;
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.ok(findings.some((f) => f.ruleId === 'API_RESPONSE_SCHEMA_NARROWED' && f.message.includes("property 'name'")));
  });

  it('detects API_RESPONSE_SCHEMA_NARROWED for incompatible type change', () => {
    const head = clone(BASE_OPENAPI);
    head.paths['/products'].get.responses['200'].content['application/json'].schema.properties.price.type = 'string';
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.ok(findings.some((f) => f.ruleId === 'API_RESPONSE_SCHEMA_NARROWED' && f.message.includes('integer') && f.message.includes('string')));
  });

  it('allows backwards-compatible integer -> number widening in response schema', () => {
    const head = clone(BASE_OPENAPI);
    head.paths['/products'].get.responses['200'].content['application/json'].schema.properties.price.type = 'number';
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.equal(findings.length, 0);
  });

  it('detects API_AUTH_REMOVED_OR_WEAKENED when endpoint clears security requirement', () => {
    const head = clone(BASE_OPENAPI);
    head.paths['/orders'].delete.security = [];
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.ok(findings.some((f) => f.ruleId === 'API_AUTH_REMOVED_OR_WEAKENED' && f.severity === 'error'));
  });

  it('passes cleanly for non-breaking additions (new endpoint, optional param, new response field)', () => {
    const head = clone(BASE_OPENAPI);
    head.paths['/products'].get.parameters.push({ name: 'sort', in: 'query', required: false, schema: { type: 'string' } });
    head.paths['/products'].get.responses['200'].content['application/json'].schema.properties.description = { type: 'string' };
    head.paths['/categories'] = { get: { responses: { 200: { description: 'OK' } } } };
    const findings = diffApiSpecs(
      parseOpenApiSpec(JSON.stringify(BASE_OPENAPI), 'openapi.json'),
      parseOpenApiSpec(JSON.stringify(head), 'openapi.json'),
    );
    assert.equal(findings.length, 0);
  });

  it('detects OpenAPI YAML breaking diff end-to-end', () => {
    const baseYaml = `
openapi: "3.0.3"
info:
  title: Billing
  version: "1.0.0"
paths:
  /invoices:
    get:
      responses:
        "200":
          description: OK
`;
    const headYaml = `
openapi: "3.0.3"
info:
  title: Billing
  version: "2.0.0"
paths:
  /invoices:
    get:
      parameters:
        - name: account_id
          in: query
          required: true
          schema:
            type: string
      responses:
        "200":
          description: OK
`;
    const findings = diffApiSpecs(
      parseOpenApiSpec(baseYaml, 'api.yaml'),
      parseOpenApiSpec(headYaml, 'api.yaml'),
    );
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'API_REQUIRED_PARAM_ADDED');
  });

  it('audits OWASP API Top 10 static issues (http server, wildcard CORS, sensitive query param, empty security)', () => {
    const spec = parseOpenApiSpec(`
openapi: "3.0.3"
info:
  title: Insecure API
  version: "1.0.0"
servers:
  - url: http://api.production.example.com
  - url: http://localhost:3000
security:
  - apiKey: []
paths:
  /account:
    get:
      security: []
      parameters:
        - name: api_key
          in: query
          schema:
            type: string
      responses:
        "200":
          description: OK
          headers:
            Access-Control-Allow-Origin:
              example: "*"
  /health:
    get:
      security: []
      responses:
        "200":
          description: OK
`, 'insecure.yaml');
    const findings = auditApiSpec(spec);
    assert.ok(findings.some((f) => f.message.includes('api.production.example.com')));
    assert.ok(!findings.some((f) => f.message.includes('localhost:3000')));
    assert.ok(findings.some((f) => f.message.includes('Wildcard (*) CORS')));
    assert.ok(findings.some((f) => f.message.includes("Sensitive parameter 'api_key'")));
    assert.ok(findings.some((f) => f.message.includes('GET /account') && f.message.includes('security: []')));
    assert.ok(!findings.some((f) => f.message.includes('GET /health')));
  });

  it('detects PROTO_BREAKING_CHANGE for unreserved deletion, reused tag, field number change, and RPC removal', () => {
    const base = parseProtoSpec(`
syntax = "proto3";
message Order {
  string id = 1;
  string customer = 2;
  int32 total = 3;
}
service OrderService {
  rpc CreateOrder(Order) returns (Order);
  rpc DeleteOrder(Order) returns (Order);
}
`, 'orders.proto');
    const head = parseProtoSpec(`
syntax = "proto3";
message Order {
  string id = 10;
  string buyer_id = 2;
}
service OrderService {
  rpc CreateOrder(Order) returns (Order);
}
`, 'orders.proto');
    const findings = diffApiSpecs(base, head);
    assert.ok(findings.some((f) => f.ruleId === 'PROTO_BREAKING_CHANGE' && f.message.includes('Changed field number')));
    assert.ok(findings.some((f) => f.ruleId === 'PROTO_BREAKING_CHANGE' && f.message.includes('Reused field number 2')));
    assert.ok(findings.some((f) => f.ruleId === 'PROTO_BREAKING_CHANGE' && f.message.includes("Deleted field 'Order.total'")));
    assert.ok(findings.some((f) => f.ruleId === 'PROTO_BREAKING_CHANGE' && f.message.includes("Removed RPC 'OrderService.DeleteOrder'")));
  });

  it('allows Protobuf field deletion when field number and name are properly reserved', () => {
    const base = parseProtoSpec(`
syntax = "proto3";
message Profile {
  string id = 1;
  string nickname = 2;
}
`, 'profile.proto');
    const head = parseProtoSpec(`
syntax = "proto3";
message Profile {
  reserved 2;
  reserved "nickname";
  string id = 1;
  string display_name = 3;
}
`, 'profile.proto');
    const findings = diffApiSpecs(base, head);
    assert.equal(findings.length, 0);
  });

  it('detects PROTO_BREAKING_CHANGE for removed enum value without reserved and changed RPC stream mode', () => {
    const base = parseProtoSpec(`
syntax = "proto3";
enum Tier {
  TIER_UNSPECIFIED = 0;
  TIER_PRO = 1;
}
service StreamService {
  rpc Events(Tier) returns (Tier);
}
`, 'tier.proto');
    const head = parseProtoSpec(`
syntax = "proto3";
enum Tier {
  TIER_UNSPECIFIED = 0;
}
service StreamService {
  rpc Events(Tier) returns (stream Tier);
}
`, 'tier.proto');
    const findings = diffApiSpecs(base, head);
    assert.ok(findings.some((f) => f.message.includes('TIER_PRO')));
    assert.ok(findings.some((f) => f.message.includes('Changed RPC signature')));
  });
});
