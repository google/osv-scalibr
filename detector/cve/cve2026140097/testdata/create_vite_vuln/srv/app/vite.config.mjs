export default {
  plugins: [],
  test: { server: { host: '0.0.0.0' } },
  server: {
    host: process.env.HOST || '0.0.0.0',
    port: 5173,
  },
};
