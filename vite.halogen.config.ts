import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
    plugins: [react()],
    define: {
        'process.env.NODE_ENV': JSON.stringify('production'),
    },
    publicDir: false,
    build: {
        outDir: 'public/build/halogen-extensions',
        emptyOutDir: true,
        manifest: 'manifest.json',
        lib: {
            entry: 'resources/js/halogen-extensions.ts',
            formats: ['es'],
            fileName: () => 'extensions.js',
            cssFileName: 'extensions',
        },
        rolldownOptions: {
            external: [
                '@halogenhq/core',
                '@halogenhq/core/registry',
                '@inertiajs/core',
                '@tiptap/core',
                'react',
                'react/jsx-runtime',
                'react-dom',
                '@inertiajs/react',
                '@halogenhq/react',
                /^@ui-sdk\//,
            ],
        },
    },
});
