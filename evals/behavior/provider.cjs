// One fixed local input. Prompt text is a fixture key, never a path or URL.
const results = require('./results.json');

module.exports = class SyntheticScores {
  id() {
    return 'model-audit:synthetic';
  }

  async callApi(prompt) {
    const key = prompt.trim();
    if (!Object.hasOwn(results, key)) throw new Error('Unknown fixture');
    const output = Object.entries(results[key])
      .map(([name, count]) => `${name}=${count.passed}/${count.total}`)
      .join(' ');
    return { output };
  }
};
