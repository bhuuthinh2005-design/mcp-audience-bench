// Fixed identifiers. They are logical identifiers (RFC 8707 "resource"), not network
// addresses: the servers under test listen on 127.0.0.1 with an ephemeral port.
export const RESOURCE = 'https://files.mcp.test/mcp';        // the server under test
export const OTHER_RESOURCES = ['https://billing.mcp.test/mcp', 'https://calendar.mcp.test/mcp'];
export const ISSUER = 'https://auth.mcp.test';               // the one authorization server both servers trust
export const REQUIRED_SCOPE = 'files:read';
export const SECRET = 'SECRET-FILES-CONTENT';                // returned only if a request is authorised

// Which checks a resource server performs. `sig` is always on (a server that skips it is not "validating" anything).
export const BASELINE = { exp: true, iss: true, scope: true, aud: false };  // "valid JWT from my AS"
export const CHANGE   = { exp: true, iss: true, scope: true, aud: true  };  // + audience binding (RFC 8707 / RFC 9068)
