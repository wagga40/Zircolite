def transform(param):
    import re
    indicators = []
    param_lower = param.lower()
    ascii_text = param.isascii()

    def mentions(words, pattern):
        # Looking for fixed words in the lowercased text gives the answer of the
        # case-insensitive search, far faster, as long as the text is ASCII:
        # IGNORECASE also matches the dotless I or the long S, lower() does not.
        if ascii_text:
            return any([word in param_lower for word in words])
        return re.search(pattern, param, re.IGNORECASE)
    
    # Character substitution (e.g., `I`E`X)
    if '`' in param and re.search(r'`[A-Za-z]', param):
        indicators.append('CHAR_SUBST')
    
    # String concatenation (e.g., 'Inv'+'oke')
    if "'" in param and '+' in param and re.search(r"'[^']+'\s*\+\s*'[^']+'", param):
        indicators.append('STR_CONCAT')
    
    # -Join operator obfuscation. lower() turns nothing but ASCII letters into
    # '-join' or '-enc', so these two hold for any text.
    if '-join' in param_lower:
        indicators.append('JOIN_OP')
    
    # Format string obfuscation
    if '-f' in param_lower and re.search(r'-[fF]\s*[\'"]', param):
        indicators.append('FORMAT_STR')
    
    # Variable substitution in strings: re.search(r'\$\{[^}]+\}', param)
    # in linear time. The leftmost '${' followed by something other than
    # '}' matches as soon as any '}' comes after it. The regex form scans
    # to the end of the input from every '${' when there is no '}', which
    # is quadratic on '${${${...'.
    var_open = '${' in param and re.search(r'\$\{[^}]', param)
    if var_open and param.find('}', var_open.end()) != -1:
        indicators.append('VAR_SUBST')
    
    # Encoded command indicator
    if '-enc' in param_lower:
        indicators.append('ENC_CMD')
    
    # GzipStream / IO.Compression obfuscation
    if mentions(['gzipstream'], r'gzipstream'):
        indicators.append('GZIPSTREAM')
    
    # FromBase64String obfuscation
    if mentions(['frombase64string'], r'frombase64string'):
        indicators.append('FROMBASE64')
    
    # IO.Compression namespace
    if mentions(['io.compression'], r'io\.compression'):
        indicators.append('IO_COMPRESSION')
    
    # DeflateStream obfuscation
    if mentions(['deflatestream'], r'deflatestream'):
        indicators.append('DEFLATESTREAM')
    
    # MemoryStream obfuscation
    if mentions(['memorystream'], r'memorystream'):
        indicators.append('MEMORYSTREAM')
    
    return '|'.join(indicators) if indicators else ''
