import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) return undefined;
          if (id.includes("/node_modules/three-stdlib/")) return "three-utils";
          if (id.includes("/node_modules/three/")) return "three-vendor";
          if (id.includes("/node_modules/@react-three/")) return "r3f-vendor";
          if (id.includes("/node_modules/gsap/")) return "gsap-vendor";
          if (id.includes("/node_modules/lucide-react/")) return "icons-vendor";
          return undefined;
        },
      },
    },
  },
});
