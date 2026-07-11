const KEY_PREFIX = "blockmfa:zkauth-tree:";

export function saveZkAuthTree(merkleRoot: string, treeJson: string): void {
  localStorage.setItem(`${KEY_PREFIX}${merkleRoot}`, treeJson);
}

export function loadZkAuthTree(merkleRoot: string): string | null {
  return localStorage.getItem(`${KEY_PREFIX}${merkleRoot}`);
}
