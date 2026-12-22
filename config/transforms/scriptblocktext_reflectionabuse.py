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
    
    # Assembly loading
    if 'system.reflection.assembly' in param_lower:
        indicators.append('ASSEMBLY_LOAD')
    if 'load(' in param_lower and 'assembly' in param_lower:
        indicators.append('DYNAMIC_LOAD')
    
    # Type reflection
    if mentions(['[type]', 'gettype('], r'\[type\]|gettype\('):
        indicators.append('TYPE_REFLECTION')
    
    # Method invocation via reflection
    if mentions(['.invoke(', 'invokemember('], r'\.invoke\(|invokemember\('):
        indicators.append('INVOKE_METHOD')
    
    # GetMethod/GetField
    if mentions(['getmethod(', 'getfield(', 'getproperty('],
                r'getmethod\(|getfield\(|getproperty\('):
        indicators.append('GET_MEMBER')
    
    # Delegate creation (used in shellcode runners)
    if mentions(['getdelegateforcunctionpointer', 'marshal.getdelegateforfunctionpointer'],
                r'getdelegateforcunctionpointer|marshal\.getdelegateforfunctionpointer'):
        indicators.append('DELEGATE_CREATION')
    
    return '|'.join(indicators) if indicators else ''
