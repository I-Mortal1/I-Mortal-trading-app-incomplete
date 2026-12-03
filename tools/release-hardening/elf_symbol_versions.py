"""I_Mortal bounded readelf version metadata parser; no loader acceptance."""
import re

NAME=r'[A-Za-z0-9_.+\-]+'

def parse(text):
    if type(text) is not str or len(text)>2*1024*1024:
        raise ValueError('BOUNDED_ELF_VERSION_METADATA_REQUIRED')
    if text.strip()=='No version information found in this file.':
        return dict(definitions=[],needs={})
    section=None;definitions=set();needs={};current=None;remaining=0;blocks=0;expected=None
    for line in text.splitlines():
        if line.startswith('Version '):
            if remaining:raise ValueError('INCOMPLETE_ELF_VERSION_REQUIREMENTS')
            if section=='needs' and blocks!=expected:raise ValueError('ELF_VERSION_BLOCK_COUNT_MISMATCH')
            if line.startswith('Version definition section '):section='definitions'
            elif line.startswith('Version needs section '):
                section='needs';match=re.search(r'contains (\d+) entr(?:y|ies):$',line)
                if not match:raise ValueError('EXACT_ELF_VERSION_HEADER_REQUIRED')
                expected=int(match[1]);blocks=0
            elif line.startswith('Version symbols section '):section='symbols'
            else:raise ValueError('UNKNOWN_ELF_VERSION_SECTION')
            continue
        if section=='definitions' and 'Name:' in line:
            match=re.search(r'\bName: ('+NAME+r')\s*$',line)
            if not match:raise ValueError('EXACT_ELF_VERSION_DEFINITION_REQUIRED')
            definitions.add(match[1])
        elif section=='needs' and 'File:' in line:
            match=re.search(r'\bFile: ('+NAME+r')\s+Cnt: (\d+)\s*$',line)
            if not match or remaining or match[1] in needs:raise ValueError('EXACT_ELF_VERSION_LIBRARY_REQUIRED')
            current=match[1];remaining=int(match[2]);blocks+=1;needs[current]=[]
            if not 1<=remaining<=4096:raise ValueError('BOUNDED_ELF_VERSION_COUNT_REQUIRED')
        elif section=='needs' and 'Name:' in line:
            match=re.search(r'\bName: ('+NAME+r')\s+Flags: (none|WEAK)\s+Version: \d+\s*$',line)
            if not match or not current or not remaining:raise ValueError('EXACT_ELF_VERSION_REQUIREMENT_REQUIRED')
            if match[1] in needs[current]:raise ValueError('DUPLICATE_ELF_VERSION_REQUIREMENT')
            # Conservatively require weak namespaces too; no compatibility waiver.
            needs[current].append(match[1]);remaining-=1
    if section is None or remaining or section=='needs' and blocks!=expected:raise ValueError('INCOMPLETE_ELF_VERSION_REQUIREMENTS')
    return dict(definitions=sorted(definitions),needs=needs)

def missing_versions(metadata,providers):
    missing=[]
    for library,versions in metadata['needs'].items():
        offered=providers.get(library)
        for version in versions:
            if offered is None or version not in offered['definitions']:
                missing.append(dict(library=library,version=version))
    return missing
