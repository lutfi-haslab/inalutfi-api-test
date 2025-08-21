import { Context, Hono } from 'hono';
import { describeRoute } from 'hono-openapi';
import { getCookie, setCookie } from 'hono/cookie';
import { sign, verify } from 'hono/jwt';
import { JWTPayload } from 'hono/utils/jwt/types';
import { Environment } from '../../bindings';


export const authRoutes = new Hono<Environment>();

async function issueJwt(payload: JWTPayload, secret: string) {
    return await sign(payload, secret);
}

// Google OAuth Start
authRoutes.get('/google',
    describeRoute({
        description: 'Initiate Google OAuth flow',
        tags: ['Auth V2'],
        parameters: [
            {
                name: 'redirect',
                in: 'query',
                description: 'URL to redirect to after successful authentication',
                required: false,
                example: 'https://example.com/dashboard'
            }
        ],
        responses: {
            302: {
                description: 'Redirect to Google OAuth consent screen'
            }
        }
    }),
    (c: Context) => {
        const redirect = c.req.query('redirect');
        const q = new URLSearchParams({
            client_id: c.env.GOOGLE_CLIENT_ID,
            redirect_uri: c.env.GOOGLE_REDIRECT_URI,
            response_type: 'code',
            scope: 'openid email profile',
            access_type: 'offline',
            prompt: 'consent',
            ...(redirect && { state: encodeURIComponent(redirect) }),
        });
        return c.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${q}`);
    }
);


// Profile
authRoutes.get(
  '/profile',
  describeRoute({
    description: 'Get authenticated user profile',
    tags: ['Auth V2'],
    security: [{ Bearer: [] }],
    responses: {
      200: {
        description: 'Profile retrieved successfully',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                user: {
                  type: 'object',
                  properties: {
                    sub: { type: 'string', example: '1234567890' },
                    name: { type: 'string', example: 'John Doe' },
                    email: { type: 'string', example: 'user@example.com' },
                    avatar_url: { type: 'string', example: 'https://example.com/avatar.jpg' },
                  },
                },
              },
            },
          },
        },
      },
      401: {
        description: 'Unauthorized',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                error: { type: 'string', example: 'Unauthorized' },
              },
            },
          },
        },
      },
    },
  }),
  async (c) => {
    const token =
      getCookie(c, 'token') ||
      c.req.header('authorization')?.replace('Bearer ', '');
    if (!token) return c.json({ error: 'Unauthorized' }, 401);

    let payload: JWTPayload;
    try {
      payload = await verify(token, c.env.JWT_SECRET);
    } catch {
      return c.json({ error: 'Unauthorized' }, 401);
    }

    return c.json({
      user: {
        sub: payload.sub,
        name: payload.name,
        email: payload.email,
        avatar_url: payload.picture,
      },
    });
  }
);

// Google OAuth Callback
authRoutes.get(
  '/google/callback',
  describeRoute({
    description: 'Google OAuth callback endpoint',
    tags: ['Auth V2'],
    parameters: [
      {
        name: 'code',
        in: 'query',
        description: 'Authorization code from Google',
        required: true,
      },
      {
        name: 'state',
        in: 'query',
        description: 'Original redirect URL if provided',
        required: false,
      },
    ],
    responses: {
      200: {
        description: 'Authentication successful',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                token: {
                  type: 'string',
                  description: 'JWT token for authenticated requests',
                  example: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                },
                user: {
                  type: 'object',
                  properties: {
                    name: { type: 'string', example: 'John Doe' },
                    email: { type: 'string', example: 'user@example.com' },
                    avatar_url: {
                      type: 'string',
                      example: 'https://example.com/avatar.jpg',
                    },
                  },
                },
              },
            },
          },
        },
      },
      401: {
        description: 'Authentication failed',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                error: { type: 'string', example: 'Token exchange failed' },
              },
            },
          },
        },
      },
    },
  }),
  async (c) => {
    const code = c.req.query('code') as string;
    const redirect = c.req.query('state')
      ? decodeURIComponent(c.req.query('state')!)
      : null;

    // Exchange code for token
    const tokenRes = await fetch(`https://oauth2.googleapis.com/token`, {
      method: 'POST',
      body: new URLSearchParams({
        code,
        client_id: c.env.GOOGLE_CLIENT_ID,
        client_secret: c.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: c.env.GOOGLE_REDIRECT_URI,
        grant_type: 'authorization_code',
      }),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });

    if (!tokenRes.ok) return c.json({ error: 'Token exchange failed' }, 401);
    const { access_token }: { access_token: string } = await tokenRes.json();

    // Fetch user profile
    const profile: {
      sub: string;
      email: string;
      name: string;
      picture: string;
    } = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${access_token}` },
    }).then((r) => r.json());

    // Put user info inside JWT payload
    const jwt = await issueJwt(
      {
        sub: profile.sub,
        email: profile.email,
        name: profile.name,
        picture: profile.picture,
      },
      c.env.JWT_SECRET
    );

    setCookie(c, 'token', jwt, { httpOnly: true });
    setCookie(c, 'client-token', jwt, { path: '/' });

    if (redirect) {
      return c.redirect(redirect);
    }

    return c.json({
      token: jwt,
      user: {
        name: profile.name,
        email: profile.email,
        avatar_url: profile.picture,
      },
    });
  }
);