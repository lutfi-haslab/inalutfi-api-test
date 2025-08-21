import { swaggerUI } from "@hono/swagger-ui";
import { Hono } from "hono";
import { openAPISpecs } from "hono-openapi";
import newsRoutes from "./routes/news";
import { authRoutes } from "./routes/auth";
import { cors } from "hono/cors";

const app = new Hono<{ Bindings: CloudflareBindings }>();

app.use("*", cors());
app.route("/api/news", newsRoutes);
app.route("/api/auth", authRoutes);

// Apply the OpenAPI middleware
app.get(
  "/openapi",
  openAPISpecs(app, {
    documentation: {
      info: {
        title: "Hono API",
        version: "1.0.0",
        description: "Greeting API",
      },
      servers: [
        { url: "http://localhost:8787", description: "Local Development" },
        {
          url: "https://inagov.hasdev.workers.dev",
          description: "Production",
        },
      ],
    },
  })
);

app.get("/swagger", swaggerUI({ url: "/openapi" }));
app.get("/docs", swaggerUI({ url: "/openapi" }));

export default app;
