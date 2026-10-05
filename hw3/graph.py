from typing import TypedDict
from langgraph.graph import StateGraph, START, END


class State(TypedDict):
    """This is the data that is shared between the agents as they pass work along, 
    the order in which the fields get filled in is as follows: question, research, analysis and report
    """
    question: str
    research : str
    analysis : str
    report : str


def researcher_node(state):
    """This function will receive the state from question and look up the answer and write research from the query """
    return {"research" : "Fake text"}

graph = StateGraph(State)

graph.add_node("researcher", researcher_node)

graph.add_edge(START, "researcher")
graph.add_edge("researcher", END)
chain = graph.compile()
result = chain.invoke({"question" : "test"})
print(result)