#!/usr/bin/env node

import { Command } from 'commander';
import fs from 'fs-extra';
import path from 'path';
import chalk from 'chalk';

const program = new Command();

// Load vulnerabilities data from parent directory
const vulnerabilitiesPath = path.resolve(process.cwd(), '../vulnerabilities.json');
let vulnerabilities = {};

try {
  if (await fs.pathExists(vulnerabilitiesPath)) {
    const vulnerabilitiesContent = await fs.readFile(vulnerabilitiesPath, 'utf-8');
    vulnerabilities = JSON.parse(vulnerabilitiesContent);
  } else {
    console.warn(chalk.yellow('Warning: vulnerabilities.json not found. Using basic audit template.'));
  }
} catch (error) {
  console.warn(chalk.yellow('Warning: Could not load vulnerabilities.json. Using basic audit template.'));
}

// Loading animation function
function createLoadingAnimation(message) {
  const frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
  let frameIndex = 0;
  
  const interval = setInterval(() => {
    process.stdout.write(`\r${chalk.cyan(frames[frameIndex])} ${chalk.gray(message)}`);
    frameIndex = (frameIndex + 1) % frames.length;
  }, 100);
  
  return {
    stop: () => {
      clearInterval(interval);
      process.stdout.write('\r' + ' '.repeat(message.length + 5) + '\r'); // Clear the line
    }
  };
}

// Function to make API call to the backend
async function auditContract(solidityCode) {
  const loader = createLoadingAnimation('Analyzing contract with AI... This may take a few moments');
  
  try {
    const response = await fetch('https://sentinelx-backend.onrender.com/prompt', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        prompt: `Please audit this Solidity smart contract for security vulnerabilities and provide a detailed report:\n\n${solidityCode}`
      })
    });

    loader.stop();

    if (!response.ok) {
      const errorText = await response.text();
      console.error(chalk.red(`HTTP error! status: ${response.status}, body: ${errorText}`));
      throw new Error(`HTTP error! status: ${response.status}`);
    }

    const data = await response.json();
    
    if (!data.response) {
      console.warn(chalk.yellow('Warning: Backend returned empty or undefined response'));
      return 'No audit report generated. The backend returned an empty response.';
    }
    
    console.log(chalk.green('✅ Analysis complete!'));
    return data.response;
  } catch (error) {
    loader.stop();
    console.error(chalk.red('Error connecting to Sentinel backend:'), error.message);
    console.log(chalk.yellow('Make sure the Sentinel backend is running and accessible'));
    process.exit(1);
  }
}

// Function to extract vulnerabilities from audit report
function extractVulnerabilities(auditReport) {
  const vulnerabilities = [];
  const lines = auditReport.split('\n');
  let currentVuln = null;
  let inDetectedIssues = false;
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    
    // Check if we're in the "Detected Issues" section
    if (line.includes('## Detected Issues') || line.includes('## Issues Found') || line.includes('## Vulnerabilities')) {
      inDetectedIssues = true;
      continue;
    }
    
    // Stop if we reach another major section
    if (inDetectedIssues && line.startsWith('## ') && !line.includes('Detected Issues') && !line.includes('Issues Found') && !line.includes('Vulnerabilities')) {
      break;
    }
    
    if (inDetectedIssues) {
      // Look for issue headers (### Issue #X: or **Issue #X:)
      if (line.match(/^###?\s*Issue\s*#?\d+/i) || line.match(/^\*\*Issue\s*#?\d+/i)) {
        if (currentVuln) {
          vulnerabilities.push(currentVuln);
        }
        currentVuln = {
          title: line.replace(/^###?\s*/, '').replace(/^\*\*/, '').replace(/\*\*$/, ''),
          description: '',
          impact: '',
          location: '',
          confidence: '',
          recommendation: ''
        };
      }
      
      if (currentVuln) {
        // Extract specific fields
        if (line.includes('**Description**:') || line.includes('- **Description**:')) {
          currentVuln.description = line.replace(/.*\*\*Description\*\*:\s*/, '');
        } else if (line.includes('**Impact**:') || line.includes('- **Impact**:')) {
          currentVuln.impact = line.replace(/.*\*\*Impact\*\*:\s*/, '');
        } else if (line.includes('**Location**:') || line.includes('- **Location**:')) {
          currentVuln.location = line.replace(/.*\*\*Location\*\*:\s*/, '');
        } else if (line.includes('**Confidence**:') || line.includes('- **Confidence**:')) {
          currentVuln.confidence = line.replace(/.*\*\*Confidence\*\*:\s*/, '');
        } else if (line.includes('**Recommendation**:') || line.includes('- **Recommendation**:')) {
          currentVuln.recommendation = line.replace(/.*\*\*Recommendation\*\*:\s*/, '');
        }
        // Continue description if it spans multiple lines
        else if (!line.includes('**') && line.length > 0 && currentVuln.description && !currentVuln.impact) {
          currentVuln.description += ' ' + line;
        }
      }
    }
  }
  
  // Add the last vulnerability
  if (currentVuln) {
    vulnerabilities.push(currentVuln);
  }
  
  return vulnerabilities;
}

// Function to get severity level from impact text
function getSeverityLevel(impact) {
  if (!impact) return 'unknown';
  const impactLower = impact.toLowerCase();
  if (impactLower.includes('high') || impactLower.includes('critical')) return 'high';
  if (impactLower.includes('medium') || impactLower.includes('moderate')) return 'medium';
  if (impactLower.includes('low') || impactLower.includes('minor')) return 'low';
  return 'unknown';
}

// Function to filter vulnerabilities by severity
function filterVulnerabilitiesBySeverity(vulnerabilities, severityFilter) {
  if (!severityFilter) return vulnerabilities;
  
  const targetSeverity = severityFilter.toLowerCase();
  return vulnerabilities.filter(vuln => {
    const vulnSeverity = getSeverityLevel(vuln.impact);
    return vulnSeverity === targetSeverity;
  });
}

// Function to display vulnerabilities in a clean format
function displayVulnerabilities(vulnerabilities, severityFilter = null) {
  // Filter vulnerabilities if severity filter is provided
  const filteredVulns = filterVulnerabilitiesBySeverity(vulnerabilities, severityFilter);
  
  if (vulnerabilities.length === 0) {
    console.log(chalk.green('🎉 No vulnerabilities found in the contract!'));
    return;
  }
  
  if (filteredVulns.length === 0 && severityFilter) {
    console.log(chalk.yellow(`No ${severityFilter.toLowerCase()} severity vulnerabilities found.`));
    console.log(chalk.gray(`Total vulnerabilities found: ${vulnerabilities.length}`));
    return;
  }
  
  const displayCount = filteredVulns.length;
  const totalCount = vulnerabilities.length;
  
  if (severityFilter) {
    console.log(chalk.red(`🚨 Found ${displayCount} ${severityFilter.toLowerCase()} severity vulnerability(ies) (${totalCount} total):\n`));
  } else {
    console.log(chalk.red(`🚨 Found ${displayCount} vulnerability(ies):\n`));
  }
  
  filteredVulns.forEach((vuln, index) => {
    const severity = getSeverityLevel(vuln.impact);
    const severityIcon = severity === 'high' ? '🔴' : severity === 'medium' ? '🟡' : severity === 'low' ? '🟢' : '⚪';
    
    console.log(chalk.yellow(`${index + 1}. ${severityIcon} ${vuln.title}`));
    
    if (vuln.description) {
      console.log(chalk.white(`   Description: ${vuln.description}`));
    }
    
    if (vuln.impact) {
      const impactColor = severity === 'high' ? chalk.red : 
                         severity === 'medium' ? chalk.yellow : 
                         severity === 'low' ? chalk.green : chalk.gray;
      console.log(impactColor(`   Impact: ${vuln.impact}`));
    }
    
    if (vuln.location) {
      console.log(chalk.cyan(`   Location: ${vuln.location}`));
    }
    
    if (vuln.confidence) {
      console.log(chalk.gray(`   Confidence: ${vuln.confidence}`));
    }
    
    if (vuln.recommendation) {
      console.log(chalk.blue(`   Fix: ${vuln.recommendation}`));
    }
    
    console.log(); // Empty line between vulnerabilities
  });
}

// Function to generate audit report
async function generateAudit(filePath, options = {}) {
  const { vulnerabilitiesOnly = false, severity = null } = options;
  try {
    // Check if file exists
    if (!await fs.pathExists(filePath)) {
      console.error(chalk.red(`Error: File ${filePath} not found.`));
      process.exit(1);
    }

    // Check if file is a Solidity file
    if (!filePath.endsWith('.sol')) {
      console.error(chalk.red('Error: Please provide a Solidity (.sol) file.'));
      process.exit(1);
    }

    console.log(chalk.blue(`Reading Solidity file: ${filePath}`));
    
    // Read the Solidity file
    const solidityCode = await fs.readFile(filePath, 'utf-8');
    
    if (!solidityCode.trim()) {
      console.error(chalk.red('Error: The Solidity file is empty.'));
      process.exit(1);
    }

    // Get audit report from backend
    const auditReport = await auditContract(solidityCode);

    if (vulnerabilitiesOnly) {
      // Extract and display only vulnerabilities
      const vulnerabilities = extractVulnerabilities(auditReport);
      displayVulnerabilities(vulnerabilities, severity);
      return;
    }

    // Generate output filename
    const fileName = path.basename(filePath, '.sol');
    const outputPath = path.join(path.dirname(filePath), `${fileName}_audited.md`);

    // Write audit report to markdown file
    await fs.writeFile(outputPath, auditReport, 'utf-8');

    console.log(chalk.green(`✅ Audit completed successfully!`));
    console.log(chalk.green(`📄 Report saved to: ${outputPath}`));
    
  } catch (error) {
    console.error(chalk.red('Error during audit:'), error.message);
    process.exit(1);
  }
}

// CLI setup
program
  .name('sentinel')
  .description('CLI tool for auditing Solidity smart contracts')
  .version('1.0.0');

program
  .argument('<file>', 'Solidity file to audit (.sol)')
  .option('-v, --vulnerabilities', 'Show only vulnerabilities list instead of generating full report')
  .option('-s, --severity <level>', 'Filter vulnerabilities by severity (high, medium, low). Only works with --vulnerabilities flag')
  .description('Audit a Solidity smart contract and generate a markdown report')
  .action(async (file, options) => {
    // Validate severity option
    if (options.severity && !options.vulnerabilities) {
      console.error(chalk.red('Error: --severity flag can only be used with --vulnerabilities flag'));
      process.exit(1);
    }
    
    if (options.severity) {
      const validSeverities = ['high', 'medium', 'low'];
      const severityLower = options.severity.toLowerCase();
      if (!validSeverities.includes(severityLower)) {
        console.error(chalk.red(`Error: Invalid severity level '${options.severity}'. Valid options: high, medium, low`));
        process.exit(1);
      }
      options.severity = severityLower;
    }
    
    console.log(chalk.cyan('🛡️  Sentinel Smart Contract Auditor'));
    console.log(chalk.cyan('====================================='));
    
    if (options.severity) {
      console.log(chalk.gray(`Filtering for ${options.severity} severity vulnerabilities only`));
    }
    
    await generateAudit(file, {
      vulnerabilitiesOnly: options.vulnerabilities,
      severity: options.severity
    });
  });

// Handle case where no arguments are provided
if (process.argv.length <= 2) {
  console.log(chalk.cyan('🛡️  Sentinel Smart Contract Auditor'));
  console.log(chalk.cyan('====================================='));
  console.log(chalk.white('\nUsage: sentinel <file.sol> [options]'));
  console.log(chalk.white('\nOptions:'));
  console.log(chalk.white('  -v, --vulnerabilities              Show only vulnerabilities list'));
  console.log(chalk.white('  -s, --severity <level>             Filter by severity (high, medium, low)'));
  console.log(chalk.gray('                                     Note: --severity only works with --vulnerabilities'));
  console.log(chalk.white('\nExamples:'));
  console.log(chalk.white('  sentinel example.sol                              # Generate full audit report'));
  console.log(chalk.white('  sentinel example.sol --vulnerabilities            # Show all vulnerabilities'));
  console.log(chalk.white('  sentinel example.sol -v --severity high           # Show only high severity issues'));
  console.log(chalk.white('  sentinel example.sol -v -s medium                 # Show only medium severity issues'));
  console.log(chalk.gray('\nSeverity levels: 🔴 high, 🟡 medium, 🟢 low'));
  console.log(chalk.gray('\nFull audit generates an example_audited.md file with the complete report.'));
  process.exit(0);
}

program.parse();

export {
  generateAudit,
  auditContract,
  extractVulnerabilities,
  displayVulnerabilities
};