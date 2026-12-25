import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseOpenApiSpec,
  parseProtoSpec,
  parseYaml,
  parseYamlDocuments,
} from '../src/index.js';

describe('YAML Parser & Contract Spec Parsers', () => {
  it('parses nested YAML mappings, sequences, flow collections, booleans, numbers, and comments', () => {
    const doc = parseYaml(`
openapi: "3.0.3" # spec version
info:
  title: Orders API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
    enabled: true
tags: [orders, billing]
meta: { retries: 3, active: false, empty: null }
`);
    assert.equal(doc.openapi, '3.0.3');
    assert.equal(doc.info.title, 'Orders API');
    assert.equal(doc.servers.length, 1);
    assert.equal(doc.servers[0].url, 'https://api.example.com/v1');
    assert.equal(doc.servers[0].enabled, true);
    assert.deepEqual(doc.tags, ['orders', 'billing']);
    assert.deepEqual(doc.meta, { retries: 3, active: false, empty: null });
  });

  it('parses multi-document YAML separated by ---', () => {
    const docs = parseYamlDocuments(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
---
apiVersion: v1
kind: Service
metadata:
  name: api-svc
`);
    assert.equal(docs.length, 2);
    assert.equal(docs[0].data.kind, 'Deployment');
    assert.equal(docs[1].data.kind, 'Service');
  });

  it('parses block scalars and anchors/aliases safely', () => {
    const doc = parseYaml(`
defaults: &base
  timeout: 30
  retries: 2
description: |
  Line one
  Line two
service:
  <<: *base
  name: worker
`);
    assert.ok(doc.description.includes('Line one\nLine two'));
    assert.equal(doc.service.timeout, 30);
    assert.equal(doc.service.retries, 2);
    assert.equal(doc.service.name, 'worker');
  });

  it('parses empty key followed by zero-indent sequence (standard YAML)', () => {
    const doc = parseYaml(`
paths:
  /items:
    get:
      parameters:
      - name: limit
        in: query
        required: false
`);
    assert.equal(doc.paths['/items'].get.parameters[0].name, 'limit');
  });

  it('parses OpenAPI 3.x YAML with $ref schemas and global security', () => {
    const spec = parseOpenApiSpec(`
openapi: "3.1.0"
info:
  title: Users API
  version: "1.0.0"
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /users/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/User"
components:
  schemas:
    User:
      type: object
      required: [id, email]
      properties:
        id:
          type: string
        email:
          type: string
`, 'openapi.yaml');
    assert.equal(spec.kind, 'openapi');
    assert.equal(spec.version, '3.1.0');
    assert.deepEqual(spec.globalSecurity, ['bearerAuth']);
    const ep = spec.endpoints['GET /users/{id}'];
    assert.ok(ep);
    assert.equal(ep.parameters['path:id'].required, true);
    assert.equal(ep.responses['200'].schema.properties.email.type, 'string');
  });

  it('parses Swagger 2.0 JSON spec with definitions and body parameter', () => {
    const spec = parseOpenApiSpec(JSON.stringify({
      swagger: '2.0',
      info: { title: 'Legacy API', version: '2.0' },
      host: 'api.example.com',
      basePath: '/v2',
      schemes: ['https'],
      paths: {
        '/orders': {
          post: {
            parameters: [
              {
                name: 'body',
                in: 'body',
                schema: { $ref: '#/definitions/OrderInput' },
              },
            ],
            responses: {
              201: {
                description: 'Created',
                schema: {
                  type: 'object',
                  properties: { orderId: { type: 'string' } },
                },
              },
            },
          },
        },
      },
      definitions: {
        OrderInput: {
          type: 'object',
          required: ['sku'],
          properties: { sku: { type: 'string' } },
        },
      },
    }), 'swagger.json');
    assert.equal(spec.version, '2.0');
    assert.deepEqual(spec.servers, ['https://api.example.com/v2']);
    assert.deepEqual(spec.endpoints['POST /orders'].requestBody.schema.required, ['sku']);
    assert.equal(spec.endpoints['POST /orders'].responses['201'].schema.properties.orderId.type, 'string');
  });

  it('parses Protobuf v3 messages, nested messages, reserved tags/names, enums, and services', () => {
    const proto = parseProtoSpec(`
syntax = "proto3";
package acme.v1;

// User message
message User {
  reserved 9, 10 to 12;
  reserved "legacy_code";
  string id = 1;
  repeated string roles = 2;
  message Address {
    string city = 1;
  }
  Address address = 3;
}

enum Status {
  STATUS_UNSPECIFIED = 0;
  STATUS_ACTIVE = 1;
}

service UserService {
  rpc GetUser(GetUserRequest) returns (User);
  rpc WatchUsers(GetUserRequest) returns (stream User);
}
`, 'proto/user.proto');
    assert.equal(proto.kind, 'proto');
    assert.equal(proto.messages.User.fields.id.number, 1);
    assert.equal(proto.messages.User.fields.roles.label, 'repeated');
    assert.ok(proto.messages.User.reservedNumbers.includes(11));
    assert.ok(proto.messages.User.reservedNames.includes('legacy_code'));
    assert.equal(proto.messages['User.Address'].fields.city.number, 1);
    assert.equal(proto.enums.Status.values.STATUS_ACTIVE, 1);
    assert.equal(proto.services.UserService.rpcs.WatchUsers.outputStream, true);
  });

  it('returns null for non-OpenAPI JSON or YAML files', () => {
    assert.equal(parseOpenApiSpec('{"name":"pkg","version":"1.0.0"}', 'package.json'), null);
    assert.equal(parseOpenApiSpec('apiVersion: v1\nkind: ConfigMap\n', 'cm.yaml'), null);
  });
});
