"""Fail verification on unreviewed high-priority SpotBugs/FindSecBugs findings."""
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

def main():
    source = Path(sys.argv[1])
    root = ET.parse(source).getroot()
    errors = root.find('Errors')
    if errors is not None and (int(errors.get('errors', 0)) or int(errors.get('missingClasses', 0))):
        print('Static analysis incomplete; inspect Errors in the XML report', file=sys.stderr)
        return 2
    findings = root.findall('BugInstance')
    high = []
    for finding in findings:
        if finding.get('priority') == '1':
            line = finding.find('SourceLine')
            high.append({'type': finding.get('type'), 'message': finding.findtext('LongMessage'),
                         'source': line.get('sourcepath') if line is not None else None,
                         'line': line.get('start') if line is not None else None})
    print(json.dumps({'reported_findings': len(findings), 'unreviewed_high_priority': high}, indent=2))
    return 1 if high else 0

if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, IndexError, ET.ParseError) as error:
        print(f'Static analysis incomplete: {error}', file=sys.stderr)
        sys.exit(2)
