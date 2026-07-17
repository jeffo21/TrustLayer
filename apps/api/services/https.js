export function checkHTTPS(url) {
  return {
    secure: url.protocol === "https:"
  };
}