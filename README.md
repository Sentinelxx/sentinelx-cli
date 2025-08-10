# Sentinel CLI - Smart Contract Auditor

A command-line tool for auditing Solidity smart contracts using the Sentinel backend.

## Prerequisites

1. Make sure the Sentinel backend is running on `http://localhost:3000`
2. Navigate to the main project directory and start the backend:
   ```bash
   cd ..
   npm start
   ```

## Installation

The CLI tool is already linked globally. You can use it from anywhere with the `sentinel` command.

## Usage

```bash
sentinel <solidity-file.sol>
```

### Example

```bash
sentinel example.sol
```

This will:
1. Read the `example.sol` file
2. Send it to the Sentinel backend for analysis
3. Generate an `example_audited.md` file with the complete audit report

## Features

- ✅ Reads Solidity (.sol) files
- ✅ Connects to Sentinel backend for AI-powered analysis
- ✅ Generates detailed markdown audit reports
- ✅ Colorful terminal output with progress indicators
- ✅ Error handling and validation

## Output

The tool generates a markdown file with the naming pattern: `{filename}_audited.md`

For example:
- Input: `MyContract.sol`
- Output: `MyContract_audited.md`

## Error Handling

The CLI tool includes comprehensive error handling for:
- File not found
- Non-Solidity files
- Empty files
- Backend connection issues
- Network errors

## Development

To modify the CLI tool:
1. Edit `index.js`
2. Run `npm link` to update the global command
3. Test with `sentinel example.sol`

## Troubleshooting

**"Error connecting to Sentinel backend"**
- Make sure the backend server is running on port 3000
- Check that you have valid API keys configured in the backend

**"File not found"**
- Verify the file path is correct
- Ensure the file has a `.sol` extension

**"Permission denied"**
- On Unix systems, ensure the script has execute permissions
- Run `chmod +x index.js` if needed