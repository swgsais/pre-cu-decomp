def sh(x):
    for p,q in (('?$basic_string@DV?$char_traits@D@_STL@@V?$allocator@D@2@@_STL@@','STR'),('?$basic_string@_SV?$char_traits@_S@_STL@@V?$allocator@_S@2@@_STL@@','WSTR'),('V?$allocator@','Al@'),('@_STL@@','@S@'),('U?$_Rb_tree_iterator@','IT@'),('U?$_Nonconst_traits@','NC@'),('U?$_Const_traits@','CO@'),('@MessageDispatch@@','@MD@'),('PAV?$Transceiver@','*TR@'),('U?$_Rb_tree_node@','NODE@'),('U?$_Select1st@','S1@')): x=x.replace(p,q)
    return x
