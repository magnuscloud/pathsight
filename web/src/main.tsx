import React from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import { RedactProvider } from "./lib/redact";
import { FilterProvider } from "./lib/filters";
import "./styles.css";

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <FilterProvider>
      <RedactProvider>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </RedactProvider>
    </FilterProvider>
  </React.StrictMode>,
);
