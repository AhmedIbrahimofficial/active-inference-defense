import tree_sitter_javascript as tsjs
from tree_sitter import Language, Parser

lang = Language(tsjs.language())
p = Parser(lang)

src = b"""
function greet(name) {
    console.log(name);
    return helper(name);
}
"""
tree = p.parse(src)
root = tree.root_node

def show(node, indent=0, maxdepth=6):
    if indent > maxdepth * 2:
        return
    info = ''
    if not node.children:
        info = ' ' + repr(node.text[:40])
    print(' '*indent + node.type + info)
    for c in node.children:
        show(c, indent+2, maxdepth)

show(root)
