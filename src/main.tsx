import "./zod-init.ts"
import { StrictMode } from "react"
import { createRoot, hydrateRoot } from "react-dom/client"
import { App } from "./App.tsx"
import "./style.css"

const root = document.getElementById("root")
if (root) {
  const app = (
    <StrictMode>
      <App initialPath={location.pathname} />
    </StrictMode>
  )
  if (root.hasChildNodes()) {
    hydrateRoot(root, app)
  } else {
    createRoot(root).render(app)
  }
}
